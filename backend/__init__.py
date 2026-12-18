"""NIDS Backend Package.

Core packet capture, parsing, traffic analysis, detection, alerting, and pipeline modules.
"""

from backend.pipeline import NIDSPipeline, PipelineResult

__all__ = [
    "NIDSPipeline",
    "PipelineResult",
]
