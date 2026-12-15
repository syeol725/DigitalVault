"""Local AI-assisted anomaly analysis for DigitalVault audit events.

This module never reads documents, passwords, recovery keys, or encryption keys.
It analyzes only already-decrypted security-event timestamps and event names.
"""
from collections import Counter
from datetime import datetime
from math import sin, cos, tau

MINIMUM_EVENTS = 20


def _event_features(records):
    parsed = []
    for record in records:
        try:
            timestamp = datetime.fromisoformat(str(record["time"]).replace("Z", "+00:00"))
            event = str(record["event"])[:64]
        except (KeyError, TypeError, ValueError):
            continue
        parsed.append((timestamp, event))

    parsed.sort(key=lambda item: item[0])
    counts = Counter(event for _time, event in parsed)
    features = []
    for index, (timestamp, event) in enumerate(parsed):
        hour = timestamp.hour + timestamp.minute / 60
        weekday = timestamp.weekday()
        recent = sum(
            1 for previous, _name in parsed[:index]
            if 0 <= (timestamp - previous).total_seconds() <= 900
        )
        features.append([
            sin(tau * hour / 24), cos(tau * hour / 24),
            sin(tau * weekday / 7), cos(tau * weekday / 7),
            min(counts[event], 100), min(recent, 20),
        ])
    return parsed, features


def analyze_security_events(records):
    """Return a conservative local anomaly report; insufficient history is not scored."""
    if not isinstance(records, list):
        raise TypeError("보안 기록 형식이 올바르지 않습니다.")
    parsed, features = _event_features(records)
    if len(parsed) < MINIMUM_EVENTS:
        return {
            "status": "insufficient_data",
            "event_count": len(parsed),
            "minimum_events": MINIMUM_EVENTS,
            "anomalies": [],
            "message": (
                f"AI 분석을 위한 기록이 부족합니다. 현재 {len(parsed)}건이며 "
                f"최소 {MINIMUM_EVENTS}건이 필요합니다."
            ),
        }

    try:
        from sklearn.ensemble import IsolationForest
    except ImportError as error:
        raise RuntimeError(
            "AI 분석 모듈이 설치되지 않았습니다. 프로그램을 최신 버전으로 업데이트하세요."
        ) from error

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42,
    )
    predictions = model.fit_predict(features)
    scores = model.decision_function(features)
    anomalies = []
    for (timestamp, event), prediction, score in zip(parsed, predictions, scores):
        if prediction == -1:
            anomalies.append({
                "time": timestamp.isoformat(),
                "event": event,
                "score": round(float(score), 4),
            })
    anomalies.sort(key=lambda item: item["score"])
    return {
        "status": "analyzed",
        "event_count": len(parsed),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "message": (
            f"총 {len(parsed)}건을 분석했습니다. "
            f"주의가 필요한 이상 패턴 후보 {len(anomalies)}건을 찾았습니다."
            if anomalies else
            f"총 {len(parsed)}건을 분석했습니다. 뚜렷한 이상 패턴 후보가 발견되지 않았습니다."
        ),
        "disclaimer": "AI 결과는 참고용 후보이며 공격 여부를 확정하지 않습니다.",
    }
