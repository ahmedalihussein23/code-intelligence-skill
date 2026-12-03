"""Deliberately unsafe teaching fixture. Never import or execute this file."""
def parse_config(raw, options=[]):
    try:
        return eval(raw)
    except:
        pass
