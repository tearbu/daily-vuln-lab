import orjson

def parse_claims(raw):
    return orjson.loads(raw)
