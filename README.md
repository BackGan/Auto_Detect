# Auto_Detect: PyOD & Ollama 기반 경량 AI 보안 이상 탐지 시스템

Wazuh SIEM 실시간 로그를 수집하여 **PyOD(Isolation Forest)**로 이상 점수를 수치화하고, **Ollama(`llama3.2:3b`)** 로컬 LLM으로 공격 유형을 자동 식별해 **Shuffle SOAR**와 연동하는 경량 보안 자동화 프로젝트입니다.<br><br>
KH정보교육원 파이널프로젝트를 수행할 때 우연히 바이브코딩 실습해보는 시간대가 겹쳐서 머신러닝 기반 공격 탐지 및 위협 분석을 하는 스크립트를 제작할 때 Antigravity를 사용했습니다.<br>
실제로 정보보안 프로젝트의 최종 목표(결과물)는 서버 구축 기술 매뉴얼 작성이었습니다.

## 📂 문서 및 산출물 목차
- 📄 **[Auto_Detect 제작 매뉴얼](./Auto_Detect%20제작%20매뉴얼.md)** (`auto_detector.py` 및 설치 가이드 포함)
- 📄 **[Anomaly Score 기반 탐지 방법](./Anomaly%20Score%20기반%20탐지%20방법.md)**
- 📄 **[Anomaly Score 점수 기준](./Anomaly%20Score%20점수%20기준.md)**
- 📄 **[공격 시나리오 실제 확인](./공격%20시나리오%20실제%20확인.md)** (SSH Brute Force, Port Scan, SQLi, DoS, XSS 검증 결과)

## 프롬프트 생성 결과 스크린샷
<img width="1218" height="1323" alt="image" src="https://github.com/user-attachments/assets/7f77b83a-0800-42b5-be07-3b07e794a46a" />
