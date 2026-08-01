#!/usr/bin/env python3
"""스캔 to FTP 사용자별 실패 원인 진단 도구.

복합기(MFP)에서 FTP 스캔이 "일부 사용자만" 실패할 때, 실패 지점이
 - FTP 계정 인증인지
 - 대상 폴더 존재/권한인지
 - 파일 쓰기 권한인지
 - 한글 파일명 인코딩인지
 - 폴더 자동 생성(MKD) 권한인지
를 계정별로 동일한 절차로 재현해 비교한다.

사내망 PC(복합기와 같은 네트워크)에서 실행할 것. 표준 라이브러리만 사용한다.

사용법:
    python3 scan_ftp_diag.py --init            # 설정 파일 템플릿 생성
    python3 scan_ftp_diag.py -c scan_ftp.json  # 진단 실행
"""

from __future__ import annotations

import argparse
import ftplib
import io
import json
import socket
import sys
from dataclasses import dataclass, field

SAMPLE_CONFIG = {
    "mfp_ip": "172.30.1.100",
    "ftp_host": "172.30.1.200",
    "ftp_port": 21,
    "passive": True,
    "timeout": 10,
    "_주석": "accounts 에는 복합기 주소록에 등록된 FTP 수신처의 계정/경로를 그대로 옮겨 적을 것.",
    "accounts": [
        {
            "label": "서성훈 (정상 동작)",
            "user": "seo",
            "password": "CHANGE_ME",
            "path": "/scan/서성훈",
        },
        {
            "label": "이재호 (실패)",
            "user": "lee",
            "password": "CHANGE_ME",
            "path": "/scan/이재호",
        },
        {
            "label": "김정섭 (실패)",
            "user": "kim",
            "password": "CHANGE_ME",
            "path": "/scan/김정섭",
        },
    ],
}

# 복합기에서 확인할 만한 포트: 80/443 웹콘솔, 21 FTP, 9100 RAW, 161 SNMP
MFP_PORTS = [(80, "웹콘솔 HTTP"), (443, "웹콘솔 HTTPS"), (9100, "RAW 인쇄"), (161, "SNMP")]

ASCII_TEST_NAME = "scan_diag_test.txt"
HANGUL_TEST_NAME = "스캔진단_테스트.txt"
TEST_DIR_NAME = "scan_diag_dir"
TEST_PAYLOAD = b"scan-to-ftp diagnostic probe\n"

OK, FAIL, SKIP, WARN = "OK", "FAIL", "SKIP", "WARN"
MARK = {OK: "  [정상]", FAIL: "  [실패]", SKIP: "  [건너뜀]", WARN: "  [경고]"}


@dataclass
class Step:
    name: str
    status: str
    detail: str = ""


@dataclass
class AccountResult:
    label: str
    user: str
    path: str
    steps: list[Step] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str = "") -> Step:
        step = Step(name, status, detail)
        self.steps.append(step)
        print(f"{MARK[status]} {name}" + (f" — {detail}" if detail else ""))
        return step

    @property
    def first_failure(self) -> Step | None:
        return next((s for s in self.steps if s.status == FAIL), None)

    @property
    def passed(self) -> bool:
        return self.first_failure is None


def ftp_error_detail(exc: Exception) -> str:
    """ftplib 예외에서 FTP 응답코드와 메시지를 사람이 읽을 수 있게 뽑는다."""
    text = str(exc).strip()
    code = text.split(" ", 1)[0]
    hints = {
        "530": "인증 실패 — 계정/비밀번호 오류, 계정 잠김, 비밀번호 만료",
        "550": "경로 없음 또는 권한 없음 — 폴더 미존재/쓰기 권한 없음",
        "553": "파일명 거부 — 파일명 문자(한글 등) 또는 길이 문제",
        "552": "용량 초과 — 사용자 할당량(quota) 초과",
        "425": "데이터 연결 실패 — PASV/액티브 모드 또는 방화벽 문제",
        "426": "데이터 연결 중단 — 방화벽/PASV 포트 범위 문제",
    }
    hint = hints.get(code)
    return f"{text}" + (f"  ⇒ {hint}" if hint else "")


def probe_tcp(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "연결됨"
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"


def check_mfp(cfg: dict) -> None:
    host, timeout = cfg["mfp_ip"], cfg.get("timeout", 10)
    print(f"\n=== 1. 복합기 도달성 확인 ({host}) ===")
    reachable = False
    for port, desc in MFP_PORTS:
        ok, detail = probe_tcp(host, port, timeout)
        reachable |= ok
        print(f"{MARK[OK if ok else WARN]} {port:>5}/tcp {desc} — {detail}")
    if not reachable:
        print("  ※ 모든 포트 응답 없음 — 실행 PC가 복합기와 다른 네트워크에 있거나 복합기가 꺼져 있음")


def check_ftp_server(cfg: dict) -> bool:
    host, port, timeout = cfg["ftp_host"], cfg.get("ftp_port", 21), cfg.get("timeout", 10)
    print(f"\n=== 2. FTP 서버 도달성 확인 ({host}:{port}) ===")
    ok, detail = probe_tcp(host, port, timeout)
    print(f"{MARK[OK if ok else FAIL]} {port}/tcp FTP 제어 채널 — {detail}")
    if not ok:
        print("  ※ FTP 서버에 아예 닿지 않음. 단, 특정 사용자만 실패하는 증상이라면")
        print("    이 항목이 실패해도 서버 자체는 정상일 수 있음(실행 PC의 방화벽 확인).")
    return ok


def connect(cfg: dict, acct: dict, encoding: str) -> ftplib.FTP:
    ftp = ftplib.FTP()
    ftp.encoding = encoding
    ftp.connect(cfg["ftp_host"], cfg.get("ftp_port", 21), timeout=cfg.get("timeout", 10))
    ftp.set_pasv(cfg.get("passive", True))
    ftp.login(acct["user"], acct["password"])
    return ftp


def try_upload(ftp: ftplib.FTP, name: str) -> None:
    ftp.storbinary(f"STOR {name}", io.BytesIO(TEST_PAYLOAD))
    try:
        ftp.delete(name)
    except ftplib.all_errors:
        pass  # 업로드 성공이 핵심. 삭제 권한 없음은 별도 항목에서 다룸.


def diagnose_account(cfg: dict, acct: dict) -> AccountResult:
    label = acct.get("label", acct["user"])
    path = acct.get("path", "")
    res = AccountResult(label=label, user=acct["user"], path=path)

    print(f"\n--- {label}  (계정: {acct['user']}, 경로: {path or '(미지정)'}) ---")

    encoding = cfg.get("encoding", "utf-8")
    ftp = None
    try:
        ftp = connect(cfg, acct, encoding)
        res.add("FTP 로그인", OK, ftp.getwelcome().strip()[:80])
    except ftplib.error_perm as exc:
        res.add("FTP 로그인", FAIL, ftp_error_detail(exc))
        return res
    except (OSError, ftplib.all_errors) as exc:
        res.add("FTP 로그인", FAIL, f"{type(exc).__name__}: {exc}")
        return res

    try:
        try:
            res.add("현재 디렉터리(PWD)", OK, ftp.pwd())
        except ftplib.all_errors as exc:
            res.add("현재 디렉터리(PWD)", WARN, ftp_error_detail(exc))

        if path:
            try:
                ftp.cwd(path)
                res.add("대상 폴더 이동(CWD)", OK, path)
            except ftplib.all_errors as exc:
                res.add("대상 폴더 이동(CWD)", FAIL, ftp_error_detail(exc))
                # 폴더가 없는 것인지 권한이 없는 것인지 구분 시도
                try:
                    ftp.mkd(path)
                    res.add("대상 폴더 자동 생성(MKD)", WARN,
                            f"{path} 가 존재하지 않아 새로 생성됨 — 원래 폴더가 없던 것이 원인")
                    ftp.cwd(path)
                except ftplib.all_errors as exc2:
                    res.add("대상 폴더 자동 생성(MKD)", FAIL, ftp_error_detail(exc2))
                    return res
        else:
            res.add("대상 폴더 이동(CWD)", SKIP, "설정에 path 없음")

        try:
            names = ftp.nlst()
            res.add("폴더 읽기(NLST)", OK, f"항목 {len(names)}개")
        except ftplib.all_errors as exc:
            res.add("폴더 읽기(NLST)", WARN, ftp_error_detail(exc))

        try:
            try_upload(ftp, ASCII_TEST_NAME)
            res.add("파일 쓰기 권한(영문 파일명)", OK)
        except ftplib.all_errors as exc:
            detail = ftp_error_detail(exc)
            res.add("파일 쓰기 권한(영문 파일명)", FAIL, detail)
            if cfg.get("passive", True):
                # PASV 실패 가능성 확인: 액티브 모드로 재시도
                try:
                    ftp.set_pasv(False)
                    try_upload(ftp, ASCII_TEST_NAME)
                    res.add("액티브 모드 재시도", WARN,
                            "액티브 모드에서는 성공 — PASV 포트 범위/방화벽 문제")
                except ftplib.all_errors:
                    pass
                finally:
                    ftp.set_pasv(True)
            return res

        try:
            try_upload(ftp, HANGUL_TEST_NAME)
            res.add(f"한글 파일명 쓰기({encoding})", OK)
        except ftplib.all_errors as exc:
            res.add(f"한글 파일명 쓰기({encoding})", FAIL, ftp_error_detail(exc))
            alt = "cp949" if encoding.lower().replace("-", "") == "utf8" else "utf-8"
            try:
                alt_ftp = connect(cfg, acct, alt)
                if path:
                    alt_ftp.cwd(path)
                try_upload(alt_ftp, HANGUL_TEST_NAME)
                alt_ftp.quit()
                res.add(f"한글 파일명 쓰기({alt})", WARN,
                        f"{alt} 인코딩에서는 성공 — 복합기와 FTP 서버의 문자 인코딩 불일치")
            except Exception:
                res.add(f"한글 파일명 쓰기({alt})", FAIL, "대체 인코딩에서도 실패")

        try:
            ftp.mkd(TEST_DIR_NAME)
            ftp.rmd(TEST_DIR_NAME)
            res.add("하위 폴더 생성 권한(MKD)", OK)
        except ftplib.all_errors as exc:
            res.add("하위 폴더 생성 권한(MKD)", WARN,
                    ftp_error_detail(exc) + "  ⇒ 복합기의 '폴더 자동 생성' 기능 사용 시 실패함")
    finally:
        if ftp is not None:
            try:
                ftp.quit()
            except ftplib.all_errors:
                ftp.close()

    return res


def summarize(results: list[AccountResult]) -> int:
    print("\n\n=== 진단 요약 ===")
    good = [r for r in results if r.passed]
    bad = [r for r in results if not r.passed]

    for r in results:
        fail = r.first_failure
        verdict = "모든 항목 통과" if fail is None else f"'{fail.name}' 에서 실패 — {fail.detail}"
        print(f"  · {r.label}: {verdict}")

    if not bad:
        print("\n결론: FTP 서버 측에서는 모든 계정이 정상 동작합니다.")
        print("      원인은 FTP 서버가 아니라 복합기 측 설정입니다. 다음을 확인하세요.")
        print("      1) 사용자 인증 설정 → 해당 사용자의 '기능 허가'에서 스캔 송신이 금지되어 있는지")
        print("      2) 주소록 수신처의 '참조 허용 설정'(공개/개인/그룹)이 해당 사용자를 제외하는지")
        print("      3) 계정 추적(부서 관리)의 사용 매수 상한에 도달했는지")
        print("      4) 주소록에 등록된 비밀번호가 이 스크립트에 넣은 값과 실제로 같은지")
        print("      자세한 절차는 docs/scan-to-ftp-troubleshooting.md 참고.")
        return 0

    print(f"\n결론: {len(bad)}개 계정이 FTP 서버 접근 단계에서 이미 실패합니다.")
    if good:
        print(f"      정상 계정({', '.join(r.label for r in good)})과 비교하면,")
        print("      아래 지점이 실패 원인입니다. 복합기 설정이 아니라 FTP 서버/계정 문제입니다.")
    for r in bad:
        fail = r.first_failure
        print(f"      · {r.label}: {fail.name} — {fail.detail}")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="스캔 to FTP 사용자별 실패 원인 진단")
    ap.add_argument("-c", "--config", default="scan_ftp.json", help="설정 JSON 파일 경로")
    ap.add_argument("--init", action="store_true", help="설정 파일 템플릿을 만들고 종료")
    ap.add_argument("--skip-probe", action="store_true", help="복합기/서버 도달성 확인 생략")
    args = ap.parse_args()

    if args.init:
        with open(args.config, "w", encoding="utf-8") as fh:
            json.dump(SAMPLE_CONFIG, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        print(f"설정 템플릿을 만들었습니다: {args.config}")
        print("복합기 주소록에 등록된 FTP 계정/비밀번호/경로를 채운 뒤 다시 실행하세요.")
        return 0

    try:
        with open(args.config, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except FileNotFoundError:
        print(f"설정 파일이 없습니다: {args.config}\n먼저 --init 으로 템플릿을 만드세요.", file=sys.stderr)
        return 2

    if not args.skip_probe:
        check_mfp(cfg)
        check_ftp_server(cfg)

    print("\n=== 3. 계정별 FTP 동작 재현 ===")
    results = [diagnose_account(cfg, acct) for acct in cfg.get("accounts", [])]
    if not results:
        print("설정에 accounts 가 비어 있습니다.", file=sys.stderr)
        return 2
    return summarize(results)


if __name__ == "__main__":
    sys.exit(main())
