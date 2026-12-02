import pickle
from pathlib import Path

MEMORY_FILE = Path("/tmp/agent_memory.pkl")
HISTORY = []


def remember(role, content):
    HISTORY.append({"role": role, "content": content})
    MEMORY_FILE.write_bytes(pickle.dumps(HISTORY))


def recall():
    if MEMORY_FILE.exists():
        return pickle.loads(MEMORY_FILE.read_bytes())
    return []
