# Document SSO

Keycloak을 이용한 SSO 기반 전자문서 서명 및 검증 시스템

## 주요 기능

- Keycloak을 이용한 통합 인증(SSO)
- 서비스 A: ECDSA(P-256, SHA-256) 전자서명 생성
- 서비스 B: 전자서명 검증 및 문서 위변조 확인

## 실행 방법

Docker Desktop 실행 후 프로젝트 폴더에서 다음 명령어를 입력한다.

```bash
docker compose up -d --build
```

## 접속 주소

| 구분 | 주소 |
|---|---|
| Keycloak | http://localhost:8080/admin/ |
| 서비스 A | http://localhost:5001 |
| 서비스 B | http://localhost:5002 |

## 테스트 계정

- ID: student
- PW: student-demo-only

## 종료 방법

```bash
docker compose down
```

※ 로컬 실습용 프로젝트이며, 실습용 계정과 서비스 단위 서명키를 사용한다. Keycloak 로그아웃 후 다른 서비스의 로컬 세션이 유지될 수 있다. 실제 운영 환경에서는 실습용 비밀번호와 Client Secret을 변경하고 HTTPS를 적용해야 한다.
