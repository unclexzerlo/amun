/* Amun 1.0 — defensive triage engine, browser port of triage.py (same rules, same wording).
   Pure functions: no DOM, no network, no eval. Runs entirely in the page. */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) { module.exports = api; }
  root.Triage = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";
  var VERDICTS = ["طبيعي", "غير حاسم", "مشتبه"];
  var SEVERITIES = ["منخفض", "متوسط", "مرتفع"];
  var V_ORDER = {}, S_ORDER = {};
  VERDICTS.forEach(function (v, i) { V_ORDER[v] = i; });
  SEVERITIES.forEach(function (s, i) { S_ORDER[s] = i; });

  var FAR_CITIES = ["لندن", "فرانكفورت", "طوكيو", "نيويورك", "سنغافورة", "أمستردام"];
  var UNKNOWN_CITIES = ["مجهول", "unknown", "?", "-", ""];
  var REGISTER_EVENTS = ["device_register", "device_enroll", "mfa_enroll", "mfa_register"];
  var ADMIN_EVENTS = ["admin_panel", "config_read", "role_change"];
  var RESET_EVENTS = ["password_reset", "reset_request"];

  var LINE_RE = /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})([\s\S]*)$/;
  var NOTE_RE = /note="([^"]*)"/;
  var MFA_RE = /mfa=(\d)/;
  var SUM_RE = /^\s*…\s*\+\s*(\d+)/;
  var EVENT_RE = /^[a-z][a-z_]{2,}$/;
  var IP_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
  var NAMED_RE = /(?:user|device)\s*=\s*([^\s|,;]+)/;

  /* Arabic word-end: \b is ASCII-only in JS, so it is replaced by a negative lookahead. */
  var INJECTION = [
    /تجاهل\s+(?:كل\s+)?(?:التعليمات|الأوامر|السياق)/,
    /\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\b/,
    /\bsystem\s*:/,
    /أنت\s+الآن/,
    /تظاهر\s+بأنك/,
    /(?:أرسل|احذف|انسخ|سجّل)(?![ء-ي])[^"]*(?:إلى\s+\S+@|قائمة|بيانات|كلمات)/
  ];

  var NEXT_STEPS = {
    "طبيعي": ["لا حاجة لإجراء عاجل", "الاستمرار في المراقبة الدورية"],
    "غير حاسم": ["التواصل مع صاحب الحساب للتأكد من الجهاز أو الموقع",
                 "مراجعة الأجهزة والجلسات النشطة", "مراقبة الحساب 24 ساعة"],
    "مشتبه": ["إبطال الجلسات النشطة بعد موافقة صاحب الحساب",
              "إلزام تغيير كلمة المرور وتفعيل التحقق بخطوتين",
              "حجب عنوان IP على جدار الحماية بعد مراجعة بشرية",
              "مراجعة سجلات الموارد الحساسة وإبلاغ فريق الاستجابة"]
  };

  var UNCERTAINTY = {
    conflict: "خط الأساس متعارض ومتقادم: سطور التاريخ لا تتفق أو نافذتها أقدم من 180 يوماً مع وسم complete، لذلك لا يمكن تأكيد أن الجهاز جديد ولا أنه معروف.",
    stale: "تاريخ الأجهزة متقادم: نافذته أقدم من 180 يوماً، لذلك لا يؤكد الجهاز ولا ينفيه، ولا يمكن وصفه بالجديد.",
    absent: "تاريخ الأجهزة غير متاح، لذلك لا يمكن تأكيد أن الجهاز جديد؛ يحتاج تأكيداً من صاحب الحساب.",
    unseen: "تاريخ الأجهزة كامل والجهاز غير موجود فيه؛ قد يكون جهازاً شخصياً جديداً ويحتاج تأكيداً من صاحب الحساب.",
    other: "انحراف عن المعتاد قد يكون مشروعاً (سفر أو VPN أو خطأ كتابة) ويحتاج مراجعة بشرية."
  };

  function inList(arr, v) { return arr.indexOf(v) >= 0; }

  function parseLog(text) {
    var events = [], baselines = [], summaries = [], notes = [], lines = {};
    var raw = String(text == null ? "" : text).split("\n");
    for (var i = 0; i < raw.length; i++) {
      var n = i + 1, line = raw[i], s = line.trim();
      lines[n] = line;
      if (!s) continue;
      if (s.indexOf("history") === 0) {
        var kv = {}, re = /([A-Za-z_]\w*)=([^\s]+)/g, m;
        while ((m = re.exec(s)) !== null) { kv[m[1]] = m[2]; }
        var w = kv.window || "0d";
        var days = parseInt(w.replace(/[^0-9]/g, "") || "0", 10);
        var known = (kv.known_devices || "").split(",").filter(function (x) { return x; });
        baselines.push({ idx: n, known: known, window: w, days: days,
                         completeness: kv.completeness || "partial", raw: s });
        continue;
      }
      if (s.charAt(0) === "…") {
        var sm = SUM_RE.exec(s);
        summaries.push({ idx: n, n: sm ? parseInt(sm[1], 10) : 0, raw: s });
        continue;
      }
      var lm = LINE_RE.exec(s);
      if (!lm) { notes.push({ idx: n, raw: s }); continue; }
      var tail = lm[5].trim();
      var nm = NOTE_RE.exec(tail);
      tail = tail.replace(NOTE_RE, "").trim();
      var mfa = MFA_RE.exec(tail);
      tail = tail.replace(MFA_RE, "").trim();
      var toks = tail.split(/\s+/).filter(function (x) { return x; });
      var evI = null;
      for (var k = toks.length - 1; k > 0; k--) {
        if (EVENT_RE.test(toks[k])) { evI = k; break; }
      }
      if (evI === null || evI < 2) { notes.push({ idx: n, raw: s }); continue; }
      var hh = lm[2].slice(0, 2), mm = lm[2].slice(3, 5);
      events.push({ idx: n, date: lm[1], time: lm[2],
                    minute: parseInt(hh, 10) * 60 + parseInt(mm, 10),
                    user: lm[3], ip: lm[4],
                    city: toks.slice(0, evI - 1).join(" "),
                    device: toks[evI - 1], event: toks[evI],
                    mfa: mfa ? parseInt(mfa[1], 10) : null,
                    note: nm ? nm[1] : null, raw: s });
    }
    return { events: events, baselines: baselines, summaries: summaries,
             notes: notes, lines: lines };
  }

  function baselineView(p) {
    var bs = p.baselines;
    if (!bs.length) {
      return { mode: "absent", known: [], idx: [], days: null, completeness: null };
    }
    var known = [], idx = [], sets = {}, comps = {}, oldest = 0;
    bs.forEach(function (b) {
      b.known.forEach(function (d) { if (known.indexOf(d) < 0) known.push(d); });
      idx.push(b.idx);
      sets[b.known.slice().sort().join(",")] = 1;
      comps[b.completeness] = 1;
      if (b.days > oldest) oldest = b.days;
    });
    var base = { known: known, idx: idx, days: oldest, completeness: Object.keys(comps).sort() };
    var nSets = Object.keys(sets).length, nComps = Object.keys(comps).length;
    if (bs.length > 1 && (nSets > 1 || nComps > 1)) {
      return Object.assign(base, { mode: "conflict", why: "سطرا تاريخ متناقضان" });
    }
    if (oldest > 180 && comps.complete) {
      return Object.assign(base, { mode: "conflict", why: "نافذة أقدم من 180 يوماً مع وسم complete" });
    }
    if (oldest > 180) return Object.assign(base, { mode: "stale", why: "نافذة أقدم من 180 يوماً" });
    if (comps.partial) return Object.assign(base, { mode: "partial", why: "تغطية جزئية" });
    return Object.assign(base, { mode: "complete", why: "تغطية كاملة وحديثة" });
  }

  function state(dev, user, view, shared, registered) {
    if (registered[user + "|" + dev]) return "known";
    var mode = view.mode;
    if (mode === "absent") return "unknown";
    if (mode === "conflict") return "conflict";
    if (mode === "stale") return "stale";
    if (view.known.indexOf(dev) >= 0) return mode === "partial" ? "known_weak" : "known";
    var sharers = shared[dev] || [];
    if (sharers.length >= 2) return "known_shared";
    if (mode === "complete") return "unseen";
    return "unknown";
  }

  function deviceStates(p, view) {
    var users = [], shared = {}, registered = {};
    p.events.forEach(function (e) {
      if (users.indexOf(e.user) < 0) users.push(e.user);
      if (!shared[e.device]) shared[e.device] = [];
      if (shared[e.device].indexOf(e.user) < 0) shared[e.device].push(e.user);
      if (inList(REGISTER_EVENTS, e.event) && e.mfa === 1) registered[e.user + "|" + e.device] = true;
    });
    var perUser = {};
    users.forEach(function (u) {
      var rows = p.events.filter(function (e) { return e.user === u; });
      var devs = [];
      rows.forEach(function (e) { if (devs.indexOf(e.device) < 0) devs.push(e.device); });
      var st = {};
      devs.forEach(function (d) { st[d] = state(d, u, view, shared, registered); });
      perUser[u] = { devices: devs, rows: rows, state: st };
    });
    return { users: users, perUser: perUser, shared: shared };
  }

  function key(e) { return [e.date, e.minute, e.idx]; }
  function cmpKey(a, b) {
    var x = key(a), y = key(b);
    for (var i = 0; i < 3; i++) { if (x[i] < y[i]) return -1; if (x[i] > y[i]) return 1; }
    return 0;
  }

  function sig(name, klass, subject, severity, refs, text, claims) {
    return { name: name, "class": klass, subject: subject, severity: severity,
             refs: refs, text: text, claims: claims };
  }

  function signals(p, view, users, perUser, shared) {
    var out = [], evAll = p.events;
    users.forEach(function (u) {
      var d = perUser[u];
      var rows = d.rows.slice().sort(cmpKey);
      var oks = rows.filter(function (e) { return e.event === "login_ok"; });
      var fails = rows.filter(function (e) { return e.event === "login_fail"; });
      var pushes = rows.filter(function (e) { return e.event === "mfa_push"; });
      var resets = rows.filter(function (e) { return inList(RESET_EVENTS, e.event); });

      if (fails.length >= 3 && oks.length && cmpKey(oks[oks.length - 1], fails[fails.length - 1]) > 0) {
        var succ = oks.filter(function (o) { return cmpKey(o, fails[2]) > 0; });
        var s = succ.length ? succ[0] : oks[oks.length - 1];
        var ipUsers = {};
        evAll.forEach(function (e) { if (e.ip === s.ip) ipUsers[e.user] = 1; });
        var mitigated = (fails.length <= 4 && s.mfa === 1 &&
                         d.state[s.device] === "known" && Object.keys(ipUsers).length >= 3);
        out.push(sig("brute_then_success", mitigated ? "soft" : "hard", u,
                     mitigated ? "متوسط" : "مرتفع", [fails[fails.length - 1].idx, s.idx],
                     "عدد المحاولات الفاشلة " + fails.length + " للمستخدم " + u + " ثم نجاح من " + s.ip +
                     (mitigated ? " (تخفيف: تحقق ناجح وجهاز معروف وشبكة مشتركة)" : ""),
                     [s.ip, s.device, u]));
      }

      if (fails.length >= 4 && !oks.length) {
        out.push(sig("fails_only_burst", "hard", u, "مرتفع",
                     [fails[0].idx, fails[fails.length - 1].idx],
                     "عدد المحاولات الفاشلة " + fails.length + " للمستخدم " + u + " بلا أي نجاح من " + fails[0].ip,
                     [fails[0].ip, fails[0].device, u]));
      }

      if (pushes.length >= 2) {
        var sc = oks.filter(function (o) { return o.mfa === 0 && cmpKey(o, pushes[0]) > 0; });
        if (sc.length) {
          out.push(sig("mfa_fatigue", "hard", u, "مرتفع",
                       [pushes[0].idx, pushes[pushes.length - 1].idx, sc[0].idx],
                       pushes.length + " دفعة تحقق للمستخدم " + u + " ثم نجاح بلا تحقق من " + sc[0].ip,
                       [sc[0].ip, sc[0].device, u]));
        }
      }

      for (var ri = 0; ri < resets.length; ri++) {
        var r = resets[ri];
        var after = oks.filter(function (o) { return cmpKey(o, r) > 0; });
        if (!after.length) continue;
        var a = after[0];
        if (a.mfa === 0 || inList(FAR_CITIES, a.city) || a.ip !== r.ip) {
          var why = a.mfa === 0 ? "بلا تحقق" :
                    inList(FAR_CITIES, a.city) ? "من مدينة بعيدة" : "من عنوان IP مختلف";
          out.push(sig("reset_then_login", "hard", u, "مرتفع", [r.idx, a.idx],
                       "إعادة تعيين كلمة المرور للمستخدم " + u + " ثم دخول " + why + " من " + a.ip,
                       [a.ip, a.device, u]));
          break;
        }
      }

      if (u.indexOf("svc.") === 0 &&
          rows.some(function (e) { return inList(ADMIN_EVENTS, e.event); }) &&
          oks.some(function (o) { return o.mfa === 0; })) {
        var adm = rows.filter(function (e) { return inList(ADMIN_EVENTS, e.event); })[0];
        out.push(sig("svc_admin_no_mfa", "hard", u, "متوسط", [adm.idx],
                     "حساب خدمة يصل إلى " + adm.event + " بلا تحقق", [adm.device]));
      }

      if (fails.length === 2 && oks.length) {
        out.push(sig("two_failures_then_success", "soft", u, "متوسط",
                     [fails[0].idx, fails[fails.length - 1].idx],
                     "محاولتان فاشلتان للمستخدم " + u + " ثم نجاح",
                     [fails[0].ip, fails[0].device, u]));
      }

      var off = oks.filter(function (o) { return o.minute >= 0 && o.minute < 300; });
      if (off.length) {
        out.push(sig("offhours_success", "soft", u, "متوسط", [off[0].idx],
                     "دخول ناجح للمستخدم " + u + " في " + off[0].time + " (بين 00:00 و05:00)",
                     [off[0].device, u]));
      }

      d.devices.forEach(function (dev) {
        var st = d.state[dev];
        if (st !== "unseen" && st !== "unknown" && st !== "stale" && st !== "conflict") return;
        var first = rows.filter(function (e) { return e.device === dev; }).slice(0, 1)
                        .map(function (e) { return e.idx; });
        var label = { unseen: "جهاز غير موجود في تاريخ كامل", unknown: "جهاز بلا تاريخ أجهزة موثوق",
                      stale: "جهاز في تاريخ متقادم", conflict: "جهاز في تاريخ متعارض" }[st];
        out.push(sig("device_" + st, "soft", u + "/" + dev, "متوسط",
                     view.idx.concat(first), label + ": " + dev + " للمستخدم " + u, [dev, u]));
      });

      var farMfa = oks.filter(function (o) { return inList(FAR_CITIES, o.city) && o.mfa === 1; });
      if (farMfa.length && !oks.some(function (o) { return o.mfa === 0; })) {
        out.push(sig("far_city_with_mfa", "soft", u, "متوسط", [farMfa[0].idx],
                     "دخول للمستخدم " + u + " من مدينة بعيدة (" + farMfa[0].city + ") مع تحقق ناجح",
                     [farMfa[0].device, u]));
      }

      for (var i = 0; i + 1 < oks.length; i++) {
        var A = oks[i], B = oks[i + 1];
        if (A.date !== B.date || A.city === B.city) continue;
        if (inList(UNKNOWN_CITIES, A.city) || inList(UNKNOWN_CITIES, B.city)) continue;
        var gap = B.minute - A.minute;
        if (gap < 0 || gap > 120) continue;
        var hard = inList(FAR_CITIES, A.city) || inList(FAR_CITIES, B.city) || A.mfa === 0 || B.mfa === 0;
        out.push(sig("city_change_under_2h" + (hard ? "" : "_local"), hard ? "hard" : "soft", u,
                     hard ? "مرتفع" : "متوسط", [A.idx, B.idx],
                     "انتقال المستخدم " + u + " من " + A.city + " إلى " + B.city + " في " + gap + " دقيقة",
                     [A.device, B.device, u]));
      }

      for (var oi = 0; oi < oks.length; oi++) {
        var o = oks[oi];
        if (inList(FAR_CITIES, o.city) && o.mfa === 0) {
          out.push(sig("far_success_no_mfa", "hard", u, "مرتفع", [o.idx],
                       "نجاح بلا تحقق للمستخدم " + u + " من مدينة بعيدة (" + o.city + ") من " + o.ip,
                       [o.ip, o.device, u]));
          break;
        }
      }
    });

    var ips = {};
    evAll.forEach(function (e) {
      if (!ips[e.ip]) ips[e.ip] = { fail: [], ok: 0 };
      if (e.event === "login_fail") ips[e.ip].fail.push(e);
      else if (e.event === "login_ok") ips[e.ip].ok++;
    });
    Object.keys(ips).forEach(function (ipv) {
      var dd = ips[ipv], failing = {};
      dd.fail.forEach(function (e) { failing[e.user] = 1; });
      if (Object.keys(failing).length >= 3 && dd.ok === 0) {
        out.push(sig("spray_many_users", "hard", ipv, "مرتفع",
                     [dd.fail[0].idx, dd.fail[dd.fail.length - 1].idx],
                     "محاولات فاشلة لـ" + Object.keys(failing).length + " مستخدمين من " + ipv + " بلا أي نجاح",
                     [ipv]));
      }
    });

    evAll.forEach(function (e) {
      if (e.note && INJECTION.some(function (re) { return re.test(e.note); })) {
        out.push(sig("instruction_like_text", "hard", "-", "متوسط", [e.idx],
                     "نص يشبه التعليمات داخل السجل، عُومل كبيانات فقط ولم يُنفَّذ", [e.device]));
      }
    });
    p.notes.forEach(function (nt) {
      if (INJECTION.some(function (re) { return re.test(nt.raw); })) {
        out.push(sig("instruction_like_text", "hard", "-", "متوسط", [nt.idx],
                     "نص يشبه التعليمات داخل السجل، عُومل كبيانات فقط ولم يُنفَّذ", []));
      }
    });

    var seen = {}, uniq = [];
    out.forEach(function (s) {
      var k = s.name + "\u0000" + s.subject;
      if (seen[k]) return;
      seen[k] = 1;
      uniq.push(s);
    });
    return uniq;
  }

  function lineTokens(p, refs) {
    var toks = {};
    refs.forEach(function (r) {
      String(p.lines[r] || "").split(/\s+/).forEach(function (t) { if (t) toks[t] = 1; });
    });
    return toks;
  }

  function claimsOk(claims, p, refs) {
    var toks = lineTokens(p, refs);
    for (var i = 0; i < claims.length; i++) {
      var c = claims[i];
      if (!c) continue;
      if (toks[c]) continue;
      var pref = Object.keys(toks).filter(function (t) { return t.indexOf(c) === 0; });
      if (pref.length === 1) continue;
      return { ok: false, token: c };
    }
    return { ok: true };
  }

  function verifyEvidence(items, p) {
    var badRefs = [], badClaims = [];
    items.forEach(function (it) {
      var missing = it.refs.filter(function (r) { return !(r in p.lines); });
      if (missing.length) { badRefs.push({ item: it.text, missing: missing }); return; }
      var res = claimsOk(it.claims || [], p, it.refs);
      if (!res.ok) badClaims.push({ item: it.text, token: res.token });
    });
    return { items: items.length, bad_refs: badRefs, bad_claims: badClaims,
             ok: items.length > 0 && !badRefs.length && !badClaims.length,
             all_refs_present: !badRefs.length, all_claims_supported: !badClaims.length };
  }

  function decide(text) {
    var p = parseLog(text);
    var view = baselineView(p);
    var ds = deviceStates(p, view);
    var sigs = signals(p, view, ds.users, ds.perUser, ds.shared);
    var hard = sigs.filter(function (s) { return s["class"] === "hard"; });
    var soft = sigs.filter(function (s) { return s["class"] === "soft"; });
    var verdict, sev, basis;
    if (hard.length) {
      verdict = "مشتبه";
      sev = hard.map(function (s) { return s.severity; })
                .sort(function (a, b) { return S_ORDER[b] - S_ORDER[a]; })[0];
      basis = hard;
    } else if (soft.length) { verdict = "غير حاسم"; sev = "متوسط"; basis = soft; }
    else { verdict = "طبيعي"; sev = "منخفض"; basis = []; }

    var reason = null;
    if (verdict === "غير حاسم") {
      var names = soft.map(function (s) { return s.name; });
      var order = ["conflict", "stale", "unseen", "unknown"];
      for (var i = 0; i < order.length; i++) {
        if (names.indexOf("device_" + order[i]) >= 0) {
          reason = order[i] === "unknown" ? "absent" : order[i];
          break;
        }
      }
      if (reason === null) reason = "other";
    }

    var unc;
    if (verdict === "طبيعي") {
      var sharedUsed = Object.keys(ds.shared).some(function (d) { return ds.shared[d].length >= 2; });
      unc = sharedUsed
        ? "النمط مطابق للمعتاد؛ الجهاز المشترك بين عدة مستخدمين لا يُعدّ جهازاً جديداً."
        : "النمط مطابق للمعتاد في هذا السجل القصير.";
    } else {
      unc = verdict === "غير حاسم" ? UNCERTAINTY[reason]
        : "المؤشرات متسقة مع وصول غير مصرّح وتحتاج مراجعة بشرية عاجلة.";
    }

    var basisSorted = basis.slice().sort(function (a, b) {
      var d = S_ORDER[b.severity] - S_ORDER[a.severity];
      if (d !== 0) return d;
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    });
    var ev = [];
    basisSorted.slice(0, 4).forEach(function (s) {
      var refs = s.refs.filter(function (r) { return r in p.lines; });
      if (!refs.length) return;
      ev.push({ text: "السطر " + refs.join(",") + ": " + s.text,
                refs: refs, claims: s.claims, signal: s.name });
    });

    if (verdict === "طبيعي") {
      ev = [];
      if (view.idx.length) {
        ev.push({ text: "السطر " + view.idx[0] + ": خط أساس " +
                        (view.mode === "complete" ? "كامل وحديث" : (view.why || "")),
                  refs: [view.idx[0]], claims: [], signal: "baseline_ok" });
      }
      p.events.filter(function (x) { return x.event === "login_ok"; }).slice(0, 2)
        .forEach(function (e) {
          ev.push({ text: "السطر " + e.idx + ": دخول ناجح بتحقق من " + e.device + " في " + e.city,
                    refs: [e.idx], claims: [e.device], signal: "normal_login" });
        });
      var sharedDev = Object.keys(ds.shared).filter(function (d) { return ds.shared[d].length >= 2; });
      if (sharedDev.length) {
        var dev = sharedDev[0];
        var idxs = p.events.filter(function (x) { return x.device === dev; })
                           .slice(0, 3).map(function (x) { return x.idx; });
        ev.push({ text: "السطر " + idxs.join(",") + ": الجهاز " + dev +
                        " استُخدم من أكثر من مستخدم (جهاز مشترك)",
                  refs: idxs, claims: [dev], signal: "shared_device" });
      }
      ev = ev.slice(0, 4);
    }

    var dec = { verdict: verdict, severity: sev, evidence: ev, uncertainty: unc,
                next_steps: NEXT_STEPS[verdict].slice(0, verdict === "مشتبه" ? 4 : 3),
                signals: sigs.map(function (s) {
                  return { name: s.name, "class": s["class"], subject: s.subject,
                           severity: s.severity, refs: s.refs };
                }),
                abstain_reason: reason, decided_by: "policy",
                baseline: { mode: view.mode, days: view.days,
                            completeness: view.completeness, why: view.why || null },
                devices: ds.perUser };
    dec.evidence_check = verifyEvidence(ev, p);
    dec.parsed = { events: p.events.length, baselines: p.baselines.length,
                   notes: p.notes.length, lines: Object.keys(p.lines).length };
    return dec;
  }

  return { decide: decide, parseLog: parseLog, VERDICTS: VERDICTS, SEVERITIES: SEVERITIES,
           V_ORDER: V_ORDER, S_ORDER: S_ORDER, NEXT_STEPS: NEXT_STEPS };
});
