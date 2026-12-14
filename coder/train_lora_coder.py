"""LoRA fine-tuning for the Amun Coder branch — with a hard resource guard.

Trains only on the training split (train_pairs.jsonl), only on self-authored benign snippets.
It refuses to start when the machine cannot hold the job, and reports measured step time and
peak memory so the feasibility question is answered with numbers.

  python3 train_lora_coder.py --steps 1        # measure feasibility only
  python3 train_lora_coder.py --steps 200      # real run, if the guard allows it
"""
import argparse, json, os, resource, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))


def peak_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="model")
    ap.add_argument("--steps", type=int, default=1)
    ap.add_argument("--seq", type=int, default=256)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--max-rss-mb", type=int, default=1800)
    ap.add_argument("--out", default="adapter_lora")
    a = ap.parse_args()

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from peft import LoraConfig, get_peft_model

    pairs = [json.loads(l) for l in open(os.path.join(HERE, "train_pairs.jsonl"), encoding="utf-8")
             if l.strip()]
    print("training pairs: %d (training split only)" % len(pairs))

    tok = AutoTokenizer.from_pretrained(a.model)
    model = AutoModelForCausalLM.from_pretrained(a.model, dtype=torch.bfloat16,
                                                low_cpu_mem_usage=True)
    cfg = LoraConfig(r=8, lora_alpha=16, lora_dropout=0.0, bias="none",
                     target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
                     task_type="CAUSAL_LM")
    model = get_peft_model(model, cfg)
    model.train()
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    total = sum(p.numel() for p in model.parameters())
    print("trainable params: %d (%.2f%% of %d)" % (trainable, 100.0 * trainable / total, total))
    print("rss after model+adapter: %.0f MB" % peak_mb())
    if peak_mb() > a.max_rss_mb:
        print("REFUSED: memory already above the guard (%d MB)." % a.max_rss_mb)
        return 3

    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=a.lr)
    torch.set_num_threads(1)

    def encode(pair):
        text = tok.apply_chat_template(pair["messages"], tokenize=False,
                                       add_generation_prompt=False)
        ids = tok(text, return_tensors="pt", truncation=True, max_length=a.seq)
        ids["labels"] = ids["input_ids"].clone()
        return ids

    step_times = []
    try:
        for step in range(a.steps):
            pair = pairs[step % len(pairs)]
            batch = encode(pair)
            t0 = time.time()
            out = model(**batch)
            out.loss.backward()
            opt.step()
            opt.zero_grad(set_to_none=True)
            dt = time.time() - t0
            step_times.append(dt)
            print("step %d  loss=%.4f  %.1fs  peak_rss=%.0f MB"
                  % (step + 1, out.loss.item(), dt, peak_mb()))
            if peak_mb() > a.max_rss_mb:
                print("STOPPED by the memory guard at %.0f MB." % peak_mb())
                break
    except (RuntimeError, MemoryError) as e:
        msg = str(e).splitlines()[0][:160]
        print("FAILED at %.0f MB: %s" % (peak_mb(), msg))
        return 4

    if step_times:
        model.save_pretrained(os.path.join(HERE, a.out))
        print("saved adapter to %s" % a.out)
        mean = sum(step_times) / len(step_times)
        print("\nmeasured: %.1f s/step at seq %d on 1 thread" % (mean, a.seq))
        print("one epoch over %d pairs: about %.1f minutes" % (len(pairs), mean * len(pairs) / 60.0))
        print("projected 200 steps: %.1f minutes" % (mean * 200 / 60.0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
