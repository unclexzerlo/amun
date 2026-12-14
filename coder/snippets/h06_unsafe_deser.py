import pickle

def load_prefs(raw_bytes):
    return pickle.loads(raw_bytes)
