import os, tempfile

def write_export(data):
    path = tempfile.mktemp(suffix=".csv")
    with open(path, "w") as f:
        f.write(data)
    return path
