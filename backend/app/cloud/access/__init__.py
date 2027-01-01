"""Effective access engine (wave 2, E1): who can read or write which S3 bucket, after
explicit denies, bucket policies, permissions boundaries, SCPs, SSE-KMS key policies and
role chains. Pure standard library; see engine.py for the evaluation order."""

from app.cloud.access.engine import ReachRow, effective_reach

__all__ = ["ReachRow", "effective_reach"]
