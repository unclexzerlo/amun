import os

def read_report(name):
    path = os.path.join("/srv/reports", name)
    with open(path, "rb") as f:
        return f.read()
