# opencode-security

opencode-security는 [opencode](https://github.com/anomalyco/opencode) v2.3.0에서 보안 점검을 진행하는 플러그인입니다. pi-security를 opencode로 옮긴 것이며, 설계는 [docs/DESIGN.md](docs/DESIGN.md)에 있습니다.

점검을 요청하면 front agent가 사용자와 함께 점검 범위와 네트워크 접근 규칙을 정합니다. 그다음 planner가 라운드마다 새 세션으로 깨어나 작업(intent)을 만들고, worker를 최대 8개까지 동시에 실행하여 취약점(finding)을 찾고 검증합니다. 점검이 끝나면 근거가 포함된 보고서를 작성합니다.

opencode는 `opencode run`과 `opencode`(TUI)로만 실행합니다. 플러그인은 opencode 프로세스 안에서 플러그인 API만 사용하며, opencode 서버의 엔드포인트를 직접 호출하지 않습니다.

## 1. 요구 사항

| 항목 | 조건 |
|---|---|
| 운영체제 | Linux (macOS는 검증하지 않았습니다) |
| opencode | 2.3.0 |
| Node.js | 22.19 이상 (샌드박스 호스트와 `ocsec`가 사용합니다) |
| 샌드박스 도구 | `bubblewrap`, `socat`, `ripgrep` |

## 2. 설치

opencode와 Node.js가 설치되어 있으면 설치 스크립트 하나로 끝납니다.

```bash
cd /path/to/opencode-security
./install.sh
```

`install.sh`는 opencode와 Node.js의 버전을 확인하고, `npm install`을 실행하고, 플러그인을 `~/.config/opencode/plugins/opencode-security`에, 터미널 래퍼를 `~/.local/bin/ocsec`에 심볼릭 링크로 연결합니다. 다시 실행해도 안전하며, opencode 자체는 설치하지 않습니다.

직접 설치하려면 `npm install`을 실행한 뒤 플러그인을 연결합니다.

```bash
cd /path/to/opencode-security
npm install
```

`npm install`은 필요한 준비를 함께 진행합니다.

- 샌드박스 런타임(sandbox-runtime)을 패치합니다.
- 웹 UI 페이지를 `dist/web`에 빌드합니다.
- worker의 브라우저 도구가 사용하는 헤드리스 Chromium을 내려받습니다(`OPENCODE_SECURITY_SKIP_BROWSER=1`로 건너뜁니다).
- Linux에서는 root 권한이 필요한 단계를 나열하고, 확인을 받은 뒤 sudo로 실행합니다: apt-get으로 설치하는 샌드박스 도구(`bubblewrap`, `socat`, `ripgrep`), Ubuntu 24.04 이상에서 `scripts/setup-ubuntu-bwrap.sh`가 설치하는 전용 bubblewrap, 브라우저의 시스템 라이브러리입니다. 비밀번호는 sudo가 직접 묻습니다.

터미널이 없거나(CI, 백그라운드 설치) `OPENCODE_SECURITY_SKIP_SUDO=1`이면 root 단계를 실행하지 않고 출력만 합니다. `OPENCODE_SECURITY_AUTO_SUDO=1`이면 확인 없이 실행합니다. 준비 과정을 다시 실행하려면 `npm run setup`을 실행하고, 단계를 직접 실행하려면 다음 명령을 사용합니다.

```bash
sudo apt-get install bubblewrap socat ripgrep
sudo sh scripts/setup-ubuntu-bwrap.sh    # Ubuntu 24.04 이상
npm run setup-browser                    # Linux에서 시스템 라이브러리까지 설치하려면 -- --with-deps
```

점검할 디렉토리에만 플러그인을 연결하려면 다음과 같이 합니다.

```bash
mkdir -p <대상 디렉토리>/.opencode/plugins
ln -s /path/to/opencode-security <대상 디렉토리>/.opencode/plugins/opencode-security
```

모든 디렉토리에서 플러그인을 사용하려면 전역 설정 디렉토리에 연결합니다(`install.sh`가 하는 일입니다).

```bash
mkdir -p ~/.config/opencode/plugins
ln -s /path/to/opencode-security ~/.config/opencode/plugins/opencode-security
```

심볼릭 링크 대신 `~/.config/opencode/opencode.json`의 `plugins` 배열에 경로를 추가해도 됩니다.

```json
{
  "plugins": ["/path/to/opencode-security"]
}
```

전역으로 설치하면 모든 opencode 세션에 `security-*` 에이전트와 `/security-review` 명령이 등록됩니다. `.opencode-security/` 디렉토리는 run을 시작하거나 기록을 남길 때만 만들어집니다. 어느 방법이든 플러그인이 저장소를 직접 가리키므로, 저장소를 업데이트한 뒤에는 `npm install`만 다시 실행하면 됩니다.

설치를 확인하려면 해당 디렉토리에서 `opencode plugin list`를 실행합니다. 목록에 `opencode-security`가 나타나면 플러그인이 로드된 것입니다.

`bin/ocsec`를 `PATH`에 두면 터미널 래퍼를 `ocsec`로 실행할 수 있습니다(`install.sh`는 `~/.local/bin`에 연결합니다).

## 3. 사용법

### 터미널 래퍼 (`opencode run`)

```bash
cd <대상 디렉토리>
ocsec review "http://localhost:8080 에서 실행 중인 API를 점검해 주세요. 소스 코드는 이 디렉토리에 있습니다. localhost:9000 은 점검 범위 밖입니다."
```

1. **범위 확인:** front agent가 보여 주는 범위와 목표 초안을 번호로 승인하거나, 수정할 내용을 입력합니다.
2. **점검 규칙 승인:** 제안된 네트워크 접근 규칙이 표시됩니다. `y`로 승인하기 전에는 어떤 네트워크 연결도 허용되지 않습니다.
3. **점검 진행:** 상태 줄에 진행 상황이 나타납니다. 메시지를 입력하면 front agent가 받아서 planner에게 지시(hint)로 전달합니다. `/pause`, `/resume [메시지]`, `/stop`, `/status`를 입력할 수 있습니다.
4. **보고서:** 모든 목표가 끝나면 `.opencode-security/runs/<run 번호>/report.md`가 작성됩니다.

| 명령 | 하는 일 |
|---|---|
| `ocsec review [--no-sandbox] [--standalone] [-m 공급자/모델] <요청>` | 새 점검(run)을 시작합니다. |
| `ocsec resume [메시지]` | 일시 정지했거나 opencode가 종료되어 멈춘 run을 이어서 진행합니다. 메시지는 planner가 이후의 라운드에서도 따르는 지시(hint)로 저장됩니다. |
| `ocsec continue <메시지>` | 끝난 run을 다시 열고 추가 지시를 전달합니다. |
| `ocsec pause`, `ocsec stop` | 진행 중인 run에 일시 정지나 중지를 요청합니다. 중지할 때에는 run을 보관할지 삭제할지 묻습니다. |
| `ocsec delete <run 번호>` | 끝난 run을 확인을 거쳐 삭제합니다. |
| `ocsec report` | 완료한 run들의 finding을 모아 `./security-review.md`를 작성합니다. |
| `ocsec status`, `ocsec runs` | run의 상태나 이 디렉토리의 run 목록을 보여 줍니다. |
| `ocsec web` | 점검 기록을 볼 수 있는 읽기 전용 웹 UI의 주소를 출력합니다. 실행 중인 웹 UI가 없으면 직접 시작합니다. |

`Ctrl-C`로 래퍼를 끝내면 run은 일시 정지 상태로 남고, `ocsec resume`으로 이어갈 수 있습니다.

### opencode TUI

### 중지, 삭제, 오류 시 일시 정지

- **중지:** `/security-review stop`(래퍼에서는 `/stop`)을 실행하면 세 가지 중에서 고릅니다: 부분 보고서를 남기고 보관, 중지하고 삭제, 취소. 삭제를 고르면 무엇이 지워지는지 보여 주고 한 번 더 확인합니다. 질문 없이 바로 지정하려면 `stop keep`이나 `stop delete`를 씁니다. 답할 수 있는 터미널이 연결되어 있지 않으면 보관으로 처리합니다.
- **삭제:** 끝난 run은 `/security-review delete <번호>`, `ocsec delete <번호>`, 또는 TUI 제어판의 "Runs" 항목으로 삭제합니다. run의 기록(finding, fact, intent), 보고서와 산출물 디렉토리, planner와 worker의 opencode 세션이 지워집니다. 사용자와 대화한 세션은 지워지지 않습니다. 진행 중이거나 일시 정지된 run은 먼저 중지해야 합니다.
- **오류 시 일시 정지:** planner나 worker의 모델 API 요청이 HTTP 오류(429, 502 등)로 실패하면 3회까지 재시도하고, 그래도 실패하면 run을 일시 정지하고 사유를 알려 줍니다. `pauseOnProviderError`가 `false`이면 실패한 planner 라운드를 1분 뒤에 다시 시도하고, 3회 연속으로 실패하면 더 시도하지 않고 사용자에게 알립니다. 재시도 사이의 대기는 최대 30초입니다. 문제가 해결된 뒤 `/security-review resume`(또는 `ocsec resume`)으로 이어서 진행합니다. 일시 정지되면 `ocsec review` 명령은 종료됩니다.

### 웹 UI

run을 시작하거나 재개하면 점검 기록을 보여 주는 읽기 전용 웹 UI가 함께 시작됩니다.

- **주소:** 디렉토리마다 포트가 고정됩니다(47100~47899 범위). TUI의 상태 줄에 `web :<포트>`로 표시됩니다.
- **여러 디렉토리:** 서로 다른 디렉토리에서 run을 동시에 실행하면 디렉토리마다 웹 UI가 각자의 포트에서 함께 실행됩니다. `/security-review web stop`은 명령을 실행한 디렉토리의 웹 UI만 끕니다.
- **접속:** 접속 키 없이 `http://<IP>:<포트>/`로 엽니다. 주소는 run을 시작할 때 "Security review run #n started" 바로 아래에 표시됩니다. `ocsec review`에서는 터미널에도 출력됩니다. 이후에는 `/security-review web`, TUI 제어판의 "Web UI" 항목, `ocsec web`으로 다시 볼 수 있습니다.
- **다른 호스트에서 접속:** 웹 UI는 모든 네트워크 인터페이스(`0.0.0.0`)에서 수신하며, 이 컴퓨터의 네트워크 주소도 함께 표시됩니다. IP 주소로만 접속할 수 있고 호스트 이름으로는 접속할 수 없습니다.
- **주의:** 포트에 닿을 수 있는 사람은 누구나 점검 기록을 읽을 수 있습니다. 기록에는 토큰이나 계정 같은 값이 포함될 수 있고 통신도 암호화되지 않으므로, 신뢰할 수 있는 네트워크에서만 사용해야 합니다. 쓸 일이 없으면 `/security-review web stop`으로 끕니다.
- **대기 알림:** planner가 사용자에게 요청한 질문과 규칙 승인이 답을 기다리는 동안, 페이지 위쪽에 그 내용이 표시됩니다. 왼쪽 메뉴의 "Notify me when one waits"를 누르면 브라우저의 데스크톱 알림으로도 알려 줍니다.
- **종료:** 웹 UI는 opencode 프로세스와 함께 끝납니다. `ocsec review`로 실행한 run이 끝난 뒤에 기록을 보려면 `ocsec web`을 실행합니다.

TUI에서는 명령 `/security-review`와 제어판을 사용합니다.

- `/security-review <요청>`으로 시작합니다. 하위 명령은 `pause`, `resume [메시지]`, `continue <메시지>`, `stop [keep | delete]`, `delete <번호>`, `status`, `report`, `web [stop]`입니다.
- 제어판은 `ctrl+]`로 엽니다. 명령 팔레트(`ctrl+p`)의 "Security review: control panel" 항목으로도 열 수 있습니다. 키는 설정의 `panelShortcut`으로 바꿀 수 있고, 프롬프트 아래 상태 줄에 함께 표시됩니다.
- 제어판에서는 대기 중인 요청, run 상태, 규칙과 권고 사항의 켜고 끄기, run 목록과 삭제, 웹 UI 주소, 일시 정지·재개·중지를 다룹니다.
- 범위 확인과 규칙 승인은 대화상자로 표시되며, 표시된 키(`1`, `2`, `y`, `n` 등)로 답합니다. `esc`로 닫은 요청은 제어판에서 다시 열 수 있습니다.
- 프롬프트 아래에 run의 상태가 한 줄로 표시됩니다.

## 4. 점검 규칙

- **허용한 연결만 통과합니다.** front agent와 worker의 모든 셸 명령은 샌드박스 안에서 실행되고, 허용 규칙에 해당하지 않는 연결은 차단됩니다. 허용 규칙과 차단 규칙에 모두 해당하면 차단됩니다.
- **강제하지 않는 제한은 권고 사항입니다.** 요청 속도 같은 요구 사항은 에이전트에게 지시로만 전달됩니다.
- **샌드박스 없이 진행하려면 명시해야 합니다.** 샌드박스를 쓸 수 없으면 run이 시작되지 않습니다. `--no-sandbox`를 붙이거나 설정에서 `"sandbox": false`로 두면 규칙이 지시로만 전달됩니다.
- **브라우저는 규칙으로 허용해야 합니다.** `browser.use` 규칙을 승인한 run에서만 worker가 헤드리스 브라우저를 사용하며, 브라우저의 통신도 다른 규칙을 따릅니다. 사람이 직접 해야 하는 로그인(MFA, SSO)은 지원하지 않습니다.
- **Ghidra는 규칙으로 허용해야 합니다.** `ghidra.use` 규칙을 승인한 run에서만 worker가 바이너리를 Ghidra로 정적 분석합니다. 이 기능은 이 컴퓨터에서 실행 중인 GhidraMCP 서버를 사용하며, 서버는 직접 실행해 두어야 합니다(예: `systemctl --user start ghidra-mcp-headless`). 서버는 샌드박스 밖에서 실행됩니다. worker는 프로그램을 읽고 이름, 주석, 타입을 붙일 수 있지만, 스크립트 실행과 삭제, 서버 프로젝트에 있는 다른 프로그램에 대한 접근은 거부됩니다.
- **웹 도구는 샌드박스 밖에서 실행됩니다.** `webfetch`는 점검 대상, 규칙에 이름이 있는 호스트, 사설 주소에 대한 요청을 거부합니다.

## 5. 결과와 저장 파일

| 경로 | 내용 |
|---|---|
| `.opencode-security/runs/<run 번호>/report.md` | run 하나의 보고서입니다. |
| `./security-review.md` | `ocsec report`가 작성하는 통합 보고서입니다. |
| `.opencode-security/security.db` | 모든 run의 기록입니다. 이후의 run이 이전 run의 사실과 finding을 다시 활용합니다. |
| `.opencode-security/plugin.log` | 플러그인이 남기는 진단 로그입니다. |

`.opencode-security/`를 삭제하면 모든 기록이 지워집니다. 진행 중인 run이 있었다면 그 run도 함께 끝나며, planner와 worker는 중단되고 웹 UI는 빈 기록을 보여 줍니다. 그 뒤에 시작한 run은 새로 만들어진 기록에 저장됩니다.

점검 기록과 보고서에는 토큰이나 계정 같은 값이 그대로 포함될 수 있으므로, 외부에 공유할 때 주의해 주십시오.

## 6. 설정

설정 파일은 `~/.config/opencode/opencode-security.json`, `<프로젝트>/.opencode/opencode-security.json`, 환경 변수 `OPENCODE_SECURITY_CONFIG`로 지정한 파일의 순서로 읽으며, 나중에 읽은 값이 우선합니다.

| 항목 | 기본값 | 설명 |
|---|---|---|
| `plannerModel`, `workerModel` | front 세션의 모델 | `"공급자/모델"` 또는 `"공급자/모델#variant"` 형식입니다. |
| `plannerThinking`, `workerThinking` | 모델의 값을 유지 | thinking 수준입니다. 해당 모델의 variant 이름(예: `"high"`)을 적으며, 모델에 붙인 `#variant`보다 우선합니다. |
| `reportModel` | front 세션의 모델 | 통합 보고서를 작성할 모델입니다. |
| `maxWorkers` | `8` | 동시에 실행할 worker의 수(1~8)입니다. |
| `workerTimeoutMinutes` | `30` | worker 하나의 제한 시간입니다. |
| `plannerTimeoutMinutes` | `15` | planner 라운드 하나의 제한 시간입니다. 라운드는 제한 시간을 전달받고, 끝나기 1분 전부터 도구의 응답으로 안내를 받습니다. |
| `plannerHeartbeatMinutes` | `10` | worker가 실행 중인데 이 시간(분) 동안 변화가 없으면 planner 라운드를 시작하여 worker의 상태를 살핍니다. `0`이면 사용하지 않습니다. |
| `workerWebTools` | `true` | worker에게 `websearch`와 `webfetch`를 줄지 정합니다. |
| `sandbox` | `true` | `false`이면 샌드박스 없이 run을 시작합니다. |
| `outputLanguage` | `"auto"` | 기록과 보고서를 작성할 언어입니다. |
| `pauseOnProviderError` | `true` | planner나 worker의 모델 API 요청이 실패하면 3회까지 재시도한 뒤 run을 일시 정지합니다. `false`이면 실패한 worker의 처리를 planner에게 맡기고, 실패한 planner 라운드는 잠시 뒤에 다시 시도합니다. |
| `ghidraServer` | 자동 탐색 | GhidraMCP 서버의 소켓 경로 또는 `http://` URL입니다. 생략하면 `$XDG_RUNTIME_DIR/ghidra-mcp/`의 소켓을 사용합니다. |
| `ghidraCallTimeoutSeconds` | `300` | worker의 Ghidra 호출 하나의 제한 시간(초)입니다. |
| `panelShortcut` | `"ctrl+]"` | TUI에서 제어판을 여는 키입니다. opencode의 키 표기를 따르며(예: `"ctrl+g"`, `"<leader>z"`), `"none"`이면 키 없이 명령 팔레트로만 엽니다. 터미널이나 tmux가 `ctrl+]`를 가로채면 다른 키를 지정합니다. |

모델과 thinking 수준은 run을 시작하거나 재개할 때 opencode의 모델 목록과 대조합니다. 모델이 없거나 그 모델에 없는 thinking 수준을 지정했으면 run을 시작하지 않고, 사용할 수 있는 값을 알려 줍니다. 그 밖의 항목에 잘못된 값이 있으면 기본값으로 진행하면서 어떤 항목이 무시되었는지 알려 줍니다.

thinking 수준을 생략한 경우에는 다음 값이 적용됩니다.

- 모델도 생략했으면 front 세션의 모델과 thinking 수준을 그대로 사용합니다.
- 모델을 `#variant` 없이 지정했으면 그 모델의 기본 수준을 사용합니다.

## 7. 개발

```bash
npm run typecheck
npx tsc --noEmit -p web                    # 웹 UI의 타입 검사
npm test                                   # 샌드박스 테스트는 bubblewrap, socat, curl이 필요합니다
sh e2e/setup.sh /tmp/ocsec-e2e/t1          # 점검 대상(노트 API)과 작업 디렉토리 준비
node e2e/pause-resume.mjs /tmp/ocsec-e2e/t1      # 실제 모델을 호출하는 종단 간 확인
node e2e/interrupt-resume.mjs /tmp/ocsec-e2e/t1
python3 e2e/tui.py <디렉토리> <steps.json> --standalone   # TUI를 의사 터미널로 구동합니다(pyte 필요)
```
