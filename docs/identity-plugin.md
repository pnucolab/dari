# 신원 확인 플러그인 (Identity plugin)

DARI에 학교·기관의 학사/인사 정보 조회를 붙이는 플러그인 인터페이스입니다.
DARI는 **인터페이스만** 정하고, 플러그인 코드는 각 대학·기관이 자기 시스템에 맞게 직접 만듭니다.

플러그인이 설정되면 회원가입이 이렇게 바뀝니다.

1. 가입자가 **학번/교번**과 **학교 비밀번호**를 입력하면 DARI가 플러그인에 조회합니다.
2. 플러그인이 돌려준 학번/교번, 이름, 학과, 직위, 재학 여부가 가입 화면에 표시됩니다.
3. 가입자가 **아이디, 이메일, IT 서비스 비밀번호**(DARI 비밀번호)를 입력하면 계정이 만들어집니다.
   이름은 플러그인이 돌려준 값을 쓰고, 가입자가 고칠 수 없습니다.

이후 이메일 인증과 관리자 승인 절차는 그대로이며, 승인 요청 메일과 관리자 화면에 조회된 정보가 함께 표시됩니다.

## 동작 규칙 (DARI 쪽)

- 학교 비밀번호는 플러그인으로 그대로 전달만 하고 **저장하거나 로그에 남기지 않습니다**.
- 재학/재직 중이 아닌 경우(`active: false`) 가입할 수 없습니다.
- 학번/교번 하나에 계정 하나입니다. 같은 학번/교번으로 이미 가입한 계정이 있으면 거절합니다
  (계정이 삭제되면 다시 가입할 수 있습니다).
- 조회 결과는 30분 동안 유효합니다. 그 안에 가입을 마치지 않으면 다시 조회해야 합니다.
- 조회 횟수 제한: IP당 10분에 10회, 학번/교번당 10분에 5회.
- 플러그인이 설정되지 않으면 회원가입은 기존 방식(아이디, 이름, 이메일, 비밀번호)입니다.

## 인터페이스

플러그인은 HTTP(S) 엔드포인트 하나를 제공하는 서비스입니다. 언어와 구현 방식은 자유입니다.

### 요청

```
POST <IDENTITY_PLUGIN_URL>
Content-Type: application/json
Accept: application/json
Authorization: Bearer <IDENTITY_PLUGIN_TOKEN>     (IDENTITY_PLUGIN_TOKEN을 설정한 경우)

{"id": "201912345", "password": "학교 비밀번호"}
```

| 필드 | 설명 |
| --- | --- |
| `id` | 가입자가 입력한 학번/교번 (앞뒤 공백 제거, 1~64자) |
| `password` | 가입자가 입력한 학교 비밀번호 (최대 1024바이트) |

플러그인은 `Authorization` 헤더의 토큰을 확인해서 DARI가 아닌 곳의 요청을 거절해야 합니다.

### 응답

**성공: `200 OK`**

```json
{
  "id": "201912345",
  "name": "홍길동",
  "department": "의예과",
  "position": "학부생",
  "status": "재학",
  "active": true
}
```

| 필드 | 필수 | 설명 |
| --- | --- | --- |
| `id` | 예 | 학번/교번. 기관 기준 표기로 돌려주면 DARI는 이 값을 저장하고 중복 가입 확인에 씁니다 (최대 64자) |
| `name` | 예 | 이름 (최대 150자) |
| `department` | 아니요 | 학과/소속 (최대 150자) |
| `position` | 아니요 | 직위/신분: 학부생, 대학원생, 교수, 직원 등 (최대 150자) |
| `status` | 아니요 | 학적/재직 상태를 기관 표현 그대로: 재학, 휴학, 재직 등 (최대 50자) |
| `active` | 예 | 지금 재학 또는 재직 중이면 `true`. `false`이면 가입할 수 없습니다 |

문자열의 앞뒤 공백과 제어 문자는 DARI가 지웁니다. 길이를 넘거나 `id`/`name`이 비어 있으면 조회 실패로 처리합니다.

**학번/교번 또는 비밀번호가 틀림: `401 Unauthorized`** (또는 `404 Not Found`). 본문은 무시합니다.

**그 밖의 상태 코드, 15초 안에 응답 없음, 64 KiB를 넘는 응답, 형식이 다른 JSON**은
"학교 조회 서비스에 연결할 수 없음"으로 처리하고 DARI 로그에 경고를 남깁니다.
리다이렉트는 따라가지 않습니다.

### 확인

```sh
curl -sS -X POST "$IDENTITY_PLUGIN_URL" \
  -H "Authorization: Bearer $IDENTITY_PLUGIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"id":"201912345","password":"..."}'
```

## 설치

1. 플러그인을 컨테이너로 만들어 `compose.override.yml`에 서비스로 추가합니다.
   DARI와 같은 compose 네트워크에 있으면 서비스 이름으로 접근할 수 있습니다.

   ```yaml
   services:
     identity:
       image: registry.example.ac.kr/dari-identity:1   # 기관이 만든 플러그인 이미지
       restart: always
       environment:
         PLUGIN_TOKEN: ${IDENTITY_PLUGIN_TOKEN}
   ```

   외부에 따로 띄운 서비스라면 그 주소를 쓰면 됩니다. 학교 비밀번호가 오가므로
   같은 호스트·내부망이 아니라면 HTTPS를 쓰세요.

2. `.env`에 추가합니다.

   ```sh
   IDENTITY_PLUGIN_URL=http://identity:8080/lookup
   IDENTITY_PLUGIN_TOKEN=<openssl rand -base64 32로 만든 값>
   ```

3. `docker compose up -d`로 다시 시작합니다. `/api/brand`의 `identity_plugin`이 `true`이면 켜진 것입니다.

끄려면 `IDENTITY_PLUGIN_URL`을 지우고 다시 시작합니다. 이미 저장된 학교 정보는 남아 있습니다.
