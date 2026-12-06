# Auto_Detect 제작 매뉴얼

날짜: 2026년 11월 12일
업무 유형: 매뉴얼

[Auto_Detect 설치 매뉴얼.txt](Auto_Detect%20%EC%A0%9C%EC%9E%91%20%EB%A7%A4%EB%89%B4%EC%96%BC/Auto_Detect_%EC%84%A4%EC%B9%98_%EB%A7%A4%EB%89%B4%EC%96%BC.txt)

[Auto_Detect 설치 매뉴얼.docx](Auto_Detect%20%EC%A0%9C%EC%9E%91%20%EB%A7%A4%EB%89%B4%EC%96%BC/Auto_Detect_%EC%84%A4%EC%B9%98_%EB%A7%A4%EB%89%B4%EC%96%BC.docx)

*참조 파일 (파이썬 스크립트 코드)

[auto_detector.py](Auto_Detect%20%EC%A0%9C%EC%9E%91%20%EB%A7%A4%EB%89%B4%EC%96%BC/auto_detector.py)

# Auto_Detect 서버 설치 매뉴얼

목차 :

1. 가상머신 설정
2. PyOD 및 Ollama 패키지 설치
3. Ollama 서비스 실행 및 모델 다운로드
4. 자동 감지 Python 스크립트 작성
5. 백그라운드 서비스 등록

주의할 점 : SHUFFLE_WEBHOOK_URL과 WAZUH_API_URL의 값을 제대로 입력해주어야 연동이 된다.
==================

## [1. 가상머신 설정]

Memory 용량을 8GB, Processors 2 * 2, Hard Disk 용량을 60GB로 설정

## [2. PyOD 및 Ollama 패키지 설치]

```bash
# dnf install -y python39 python3-pip python3-devel git curl wget
# python3.9 -m pip install --upgrade pip
# python3.9 -m pip install pyod scikit-learn pandas numpy requests
# dnf install -y zstd
# curl -fsSL https://ollama.com/install.sh | sh
```

## [3. Ollama 서비스 실행 및 모델 다운로드]

```bash
# systemctl enable --now ollama
# ollama run llama3.2:3b

# curl http://localhost:11434
```

* "Ollama is running" 문구가 출력되지 않을 시 ollama pull llama3.2:3b 실행

## [4. 자동 감지 Python 스크립트 작성]

```bash
# mkdir /opt/auto-detector

# vi /opt/auto-detector/auto_detector.py

* 코드 시작 (아래에서부터 복사 붙여넣기 하면 됨)

import time
import json
import requests
import numpy as np
import pandas as pd
from collections import defaultdict
from pyod.models.iforest import IForest

# ----------------------------------------------------
# 1. 설정 정보 (서버 IP 및 API 엔드포인트)
# ----------------------------------------------------
WAZUH_API_URL = "https://192.168.40.40:55000"  # Wazuh SIEM API (또는 OpenSearch 9200)
OLLAMA_API_URL = "http://localhost:11434/api/generate"  # 로컬 Ollama API
SHUFFLE_WEBHOOK_URL = "http://192.168.50.20:3001/api/v1/hooks/webhook_2978c8a0-ae3b-4d06-83d3-4f29560b132b"  # Shuffle SOAR Webhook

OLLAMA_MODEL = "llama3.2:3b"      # CPU 부하 감축 및 한국어 응답을 위한 모델 설정
ANOMALY_SCORE_THRESHOLD = 0.15     # 절대 이상 스코어 임계치
OLLAMA_TIMEOUT = 120              # CPU 연산 타임아웃 방지 (120초)
POLLING_INTERVAL = 10             # 백그라운드 연속 관제 주기 (초)

# PyOD 머신러닝 모델 초기화 (Isolation Forest)
clf = IForest(contamination=0.1, random_state=42)

# ----------------------------------------------------
# 2. 실제 Wazuh SIEM 로그 파싱 함수
# ----------------------------------------------------
def get_wazuh_alerts():
    """Wazuh 실제 알람 파일(alerts.json)에서 실시간 공격 피처 추출"""
    ip_stats = defaultdict(lambda: {"req": 0, "fail": 0, "size": 300})
    alert_file_path = "/var/ossec/logs/alerts/alerts.json"
    
    try:
        # Wazuh 실시간 경고 파일의 최근 200줄 읽기
        with open(alert_file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()[-200:]
            
        for line in lines:
            try:
                data = json.loads(line)
                src_ip = data.get("data", {}).get("srcip") or data.get("src_ip")
                
                # 루프백 및 내부 로컬 통신 제외
                if src_ip and not src_ip.startswith("127."):
                    ip_stats[src_ip]["req"] += 1
                    
                    # SSH 무차별 대입, 웹 스캔, Rule Level 5 이상 감지 시 실패 카운트 증가
                    rule_id = int(data.get("rule", {}).get("id", 0))
                    rule_level = int(data.get("rule", {}).get("level", 0))
                    if rule_level >= 5 or rule_id in [5710, 5711, 5716]:
                        ip_stats[src_ip]["fail"] += 1
            except Exception:
                continue

        logs = []
        for ip, stat in ip_stats.items():
            logs.append({
                "src_ip": ip,
                "features": [stat["req"], stat["fail"], stat["size"]]
            })
        return logs
    except Exception as e:
        return []

# ----------------------------------------------------
# 3. Ollama LLM 분석 및 요약 요청 함수 (인자 3개로 수정)
# ----------------------------------------------------
def analyze_with_ollama(ip_address, score, attack_details):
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
            "temperature": 0.2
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
    # 최소 2개 이상의 비교 데이터가 모였을 때 머신러닝 분석 실행
    if not logs or len(logs) < 2:
        return

    # 피처 데이터 추출 및 PyOD 학습/예측
    X = np.array([log["features"] for log in logs])
    clf.fit(X)
    scores = clf.decision_scores_
    predictions = clf.labels_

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
    print("[*] AI 기반 보안 관제 자동 탐지 파이프라인 가동...")
    while True:
        try:
            process_pipeline()
        except Exception as e:
            print(f"[-] 파이프라인 실행 중 오류 발생: {e}")
        
        time.sleep(POLLING_INTERVAL)

* 코드 끝

# cat /opt/auto-detector/auto_detector.py
```

## [5. 백그라운드 서비스 등록]

```bash
# cat << EOF >> /etc/systemd/system/auto-detector.service
[Unit]
Description=AI Auto Detection and Threat Scoring Service
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/auto-detector
ExecStart=/usr/bin/python3.9 /opt/auto-detector/auto_detector.py
Environment=PYTHONUNBUFFERED=1
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# cat /etc/systemd/system/auto-detector.service

# systemctl daemon-reload
# systemctl start auto-detector

# journalctl -u auto-detector -f
```