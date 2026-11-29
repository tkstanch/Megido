"""
Differential Analyzer - Industry standard for deciding blocked vs allowed
Instead of just status==403, compare baseline vs test
"""
from dataclasses import dataclass

@dataclass
class AnalysisResult:
    is_blocked: bool
    confidence: float
    reasons: list
    baseline_length: int
    test_length: int
    baseline_time: float
    test_time: float

def analyze_response(baseline_resp, test_resp, payload=""):
    """
    baseline_resp: Response to benign request
    test_resp: Response to test payload
    Returns AnalysisResult with confidence scoring
    """
    reasons = []
    blocked = False
    confidence = 0.0

    # 1. Status code diff
    if test_resp.status_code in [403, 406, 419, 501] and baseline_resp.status_code == 200:
        blocked = True
        reasons.append(f"Status {baseline_resp.status_code} -> {test_resp.status_code}")
        confidence += 0.4

    # 2. Length diff (WAF block pages are often fixed size)
    len_diff = abs(len(test_resp.text) - len(baseline_resp.text))
    if len_diff < 50 and test_resp.status_code != 200:
        reasons.append(f"Suspicious fixed length response ({len(test_resp.text)} bytes)")
        confidence += 0.2

    # 3. Reflection check
    reflection = payload and payload in test_resp.text if payload else False
    if reflection:
        reasons.append("Payload reflected")

    # 4. Time diff (WAF may add delay)
    time_diff = abs(test_resp.elapsed.total_seconds() - baseline_resp.elapsed.total_seconds())
    
    return AnalysisResult(
        is_blocked=blocked,
        confidence=min(confidence, 1.0),
        reasons=reasons,
        baseline_length=len(baseline_resp.text),
        test_length=len(test_resp.text),
        baseline_time=baseline_resp.elapsed.total_seconds(),
        test_time=test_resp.elapsed.total_seconds()
    )
