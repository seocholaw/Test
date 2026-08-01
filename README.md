# Test

## 스캔 to FTP 문제 진단

복합기(`172.30.1.100`)의 스캔 to FTP가 특정 사용자만 실패하는 문제를 진단하기 위한 자료.

- [`docs/scan-to-ftp-troubleshooting.md`](docs/scan-to-ftp-troubleshooting.md) — 원인 분석과 확인 절차
- [`tools/scan_ftp_diag.py`](tools/scan_ftp_diag.py) — 계정별 FTP 동작을 재현·비교하는 진단 스크립트

```bash
python3 tools/scan_ftp_diag.py --init      # 설정 템플릿 생성
python3 tools/scan_ftp_diag.py -c scan_ftp.json
```
