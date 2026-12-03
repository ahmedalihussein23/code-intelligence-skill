import json

def parse_config(raw, options=None):
    if options is None:
        options = []
    return json.loads(raw)
