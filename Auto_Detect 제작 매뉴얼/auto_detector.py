import time
import requests
import numpy as np
import pandas as pd
from pyod.models.iforest import IForest

# ----------------------------------------------------
# 1. 설정 정보 (서버 IP 및 API 엔드포인트)
# ----------------------------------------------------
WAZUH_API_URL = "https://192.168.40.40:55000"  # Wazuh SIEM API (또는 OpenSearch 9200)
OLLAMA_API_URL = "http://localhost:11434/api/generate"  # 로컬 Ollama API
SHUFFLE_WEBHOOK_URL = "http://192.168.50.20:3001/api/v1/hooks/webhook_2978c8a0-ae3b-4d06-83d3-4f29560b132b"  # Shuffle SOAR Webhook

OLLAMA_MODEL = "llama3.2:3b"      # CPU 부하 감축 및 한국어 응답을 위해 3b 또는 qwen2.5:3b 추천 (llama3:8b 사용 가능)
ANOMALY_SCORE_THRESHOLD = 0.15     # 절대 이상 스코어 임계치 (이 값 미만은 정상 트래픽으로 간주하여 차단 방지)
OLLAMA_TIMEOUT = 120              # CPU 연산 타임아웃 방지를 위해 120초로 연장
POLLING_INTERVAL = 10             # 백그라운드 연속 관제 주기 (초)

# PyOD 머신러닝 모델 초기화 (Isolation Forest)
clf = IForest(contamination=0.1, random_state=42)

# ----------------------------------------------------
# 2. Wazuh SIEM 로그 수집 함수
# ----------------------------------------------------
def get_wazuh_alerts():
    """Wazuh SIEM에서 최근 발생한 로그/알람 데이터를 수집"""
    # 실제 환경에서는 Wazuh API 인증 토큰을 발급받아 headers에 입력합니다.
    # 예시용 모의 피처 데이터 생성 (IP별 [단위시간당 요청 수, 실패 횟수, 평균 패킷 크기])
    dummy_logs = [
        {"src_ip": "192.168.20.10", "features": [150, 45, 1200]}, # 공격자 (이상 트래픽)
        {"src_ip": "192.168.40.10", "features": [5, 0, 300]},     # 정상 사용자
        {"src_ip": "192.168.40.20", "features": [10, 1, 450]},    # 정상 사용자
        {"src_ip": "192.168.40.30", "features": [8, 0, 350]},     # 정상 트래픽
    ]
    return dummy_logs

# ----------------------------------------------------
# 3. Ollama LLM 분석 및 요약 요청 함수
# ----------------------------------------------------
def analyze_with_ollama(ip_address, attack_details):
    system_prompt = (
        "당신은 최고 수준의 보안 관제 AI 분석관입니다. "
        "영어를 절대 쓰지 말고 100% 한글로만 답변하세요. "
        "입력된 이상 수치와 트래픽 특성을 바탕으로 보고서를 작성하세요."
    )
    user_prompt = f"""
    다음 위협 이벤트를 한국어로 2줄 이내로 요약하고 위험도를 평가하세요.
    - 공격자 IP: {ip_address}
    - 이상 스코어: {score:.4f}
    - 상세 내용: {attack_details}

    [출력 양식]
    요약: (한국어 1~2문장)
    위험도: (높음/중간/낮음 중 선택 및 이유 설명)
    """
    payload = {
        "model": OLLAMA_MODEL,
        "system": system_prompt,
        "prompt": user_prompt,
        "stream": False,
        "options": {
            "temperature": 0.2    # 정확도 향상을 위한 무작위성 감소
        }
    }
    try:
        response = requests.post(OLLAMA_API_URL, json=payload, timeout=OLLAMA_TIMEOUT)
        if response.status_code == 200:
            return response.json().get("response", "분석 실패")
        else:
            return f"Ollama 응답 에러 (Status: {response.status_code})"
    except Exception as e:
        return f"Ollama 통신 에러: {str(e)}"

# ----------------------------------------------------
# 4. Shuffle SOAR 대응 서버로 Webhook 발송 함수
# ----------------------------------------------------
def send_to_soar(ip_address, score, summary):
    payload = {
        "attacker_ip": ip_address,
        "anomaly_score": float(score),
        "summary": summary,
        "action": "BLOCK_IP"
    }
    try:
        res = requests.post(SHUFFLE_WEBHOOK_URL, json=payload, timeout=10)
        if res.status_code == 200:
            print(f"[+] SOAR 전송 완료 (Status: {res.status_code})")
        else:
            print(f"[-] SOAR 전송 경고 (Status: {res.status_code})")
    except Exception as e:
        print(f"[-] SOAR 전송 실패: {e}")

# ----------------------------------------------------
# 5. 메인 감지 루프 실행
# ----------------------------------------------------
def process_pipeline():
    logs = get_wazuh_alerts()
    if not logs:
        return

    # 피처 데이터 추출 및 PyOD 학습/예측
    X = np.array([log["features"] for log in logs])
    clf.fit(X)
    scores = clf.decision_scores_  # 이상 스코어 (높을수록 비정상)
    predictions = clf.labels_       # 1이면 이상 행위, 0이면 정상

    for i, log in enumerate(logs):
        src_ip = log["src_ip"]
        anomaly_score = scores[i]
        
        # PyOD 이상 판정(1) + 절대 스코어 임계치 복합 검증
        if predictions[i] == 1 and anomaly_score >= ANOMALY_SCORE_THRESHOLD:
            print(f"\n[!] 고위험 이상 행위 감지! IP: {src_ip}, Score: {anomaly_score:.4f}")

            # Ollama 자연어 분석 요청
            summary = analyze_with_ollama(
                src_ip, 
                anomaly_score, 
                f"단위시간당 요청 {log['features'][0]}회, 실패 {log['features'][1]}회, 평균 패킷 크기 {log['features'][2]}B"
            )
            print(f"[AI 분석 결과]:\n{summary}")

            # Shuffle SOAR 전송
            send_to_soar(src_ip, anomaly_score, summary)
        else:
            print(f"[*] 정상 트래픽 통과 - IP: {src_ip}, Score: {anomaly_score:.4f}")

if __name__ == "__main__":
    print("[*] AI 기반 보안 관제 자동 탐지 파이프라인 시작...")
        # 단발성 실행이 아닌 지속적 관제를 위해 1회 실행 후 종료되거나 백그라운드 루프로 동작
    while True:
        try:
            process_pipeline()
        except Exception as e:
            print(f"[-] 파이프라인 실행 중 오류 발생: {e}")
        
        # 10초간 대기 후 다음 탐지 수행 (원하는 시간(초)으로 변경 가능)
        time.sleep(10)
