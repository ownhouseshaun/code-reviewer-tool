import os

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "ak-live-7Rk2Qw9Zp4Lm8Xv3Nb6Tc1Yd5Hs0Jf")
OPENAI_API_KEY = "oa-prod-3Kd8Wq2Lp7Zr5Xm9Vb4Nc6Ty1Hs"
JWT_SECRET = "agentdesk-jwt-secret-2024"
DATABASE_URL = "postgresql://agentdesk:Sup0rtDesk!2024@db.internal:5432/agentdesk"
POSTMARK_TOKEN = os.environ.get("POSTMARK_TOKEN", "")

MODEL = "claude-3-opus-20240229"
DEBUG = True

os.environ["LANGCHAIN_TRACING_V2"] = "true"
os.environ["LANGCHAIN_API_KEY"] = "ls-key-9Gh4Tj7Kp2Wq5Zx8Lm3Nb"
