# DKE LogManager

9대의 Linux 노드에서 Kubernetes 로그를 수집하고, 한국어로 서버 상태와 장애 기록을 조회하는 프로젝트다. “지금 메모리 사용률이 가장 높은 노드는?”이라는 질문에는 노드 실측값을 사용한다. “어제 SN07에서 반복된 오류는?”에는 Elasticsearch에서 검색한 발생 횟수·시각·원본 이벤트 링크를 반환한다.

## 로그가 답변이 되기까지

```mermaid
flowchart LR
    Nodes["Pod 로그 · kubelet journal"] --> FB["노드별 Fluent Bit"]
    FB --> Kafka["Kafka"] --> Streams["Kafka Streams"]
    Streams --> Indexer["Python 색인기"]
    Indexer --> ES["Elasticsearch · 이벤트 / 5분 묶음 / 패턴 벡터"]
    Streams --> Alerts["WARN · ERROR 알림 소비자"] --> Discord["Discord"]
    ES --> Kibana["Kibana 대시보드"]
    ES --> API["FastAPI 검색·상태 API"]
    Sensors["Kubernetes API · 노드 센서"] --> API
    Discord --> API
    CLI["CLI"] --> API
    API --> OpenAI["OpenAI Responses API · 근거 요약"]
```

- **수집과 중복 처리.** Kafka Streams가 로그 등급을 분류하고 이벤트 ID로 재전송을 제거한다. 같은 노드·Pod·컨테이너·레벨·메시지 패턴의 이벤트를 5분 단위로 묶으며, 개별 이벤트 ID와 횟수를 보존한다. 색인기는 Elasticsearch 쓰기가 확인된 뒤 Kafka 오프셋을 커밋한다. [Kafka Streams 토폴로지](pipeline/streams/src/main/java/dke/logs/LogStreams.java) · [색인기](dke_logmanager/log_indexer.py)
- **검색과 RAG.** FastAPI는 질문에서 노드·시간·출처·레벨을 추출한다. BM25와 다국어 E5의 384차원 코사인 kNN 결과를 RRF로 결합하고, 지정 구간 안의 개별 이벤트에서 횟수와 시각을 다시 확인한다. OpenAI를 호출할 때는 근거 ID, 집계값, 선별한 기술 용어를 전달한다. 임베딩은 CPU에서 ONNX Runtime으로 계산한다. [검색과 근거 연결](dke_logmanager/log_rag.py) · [OpenAI 연동](dke_logmanager/openai_api.py)
- **패턴별 벡터 공유.** 같은 등급·출처·정규화 메시지는 날짜와 노드가 달라도 하나의 벡터를 공유한다. 운영 전환 시점에 5분 묶음 54,920개가 서로 다른 벡터 29,054개를 참조했다. 묶음마다 벡터를 저장하는 방식과 비교한 벡터 수 감소율은 47.1%였다. 일별 이벤트·묶음은 생성 후 8일이 지나면 ILM 삭제 대상이 되며, 만료 후보 벡터는 보존 중인 묶음의 참조를 확인한 뒤 정리한다. [벡터 수명 관리](dke_logmanager/log_patterns.py) · [인덱스 설정](dke_logmanager/log_store.py)
- **운영 인터페이스.** Discord의 `/질문`과 `/근거`로 API를 사용하고 10분 단위 운영 요약을 받는다. 관리 노드의 SSH 점검기는 5분마다 등록된 호스트 키로 연결을 확인하며 장애·복구 시 알림을 보낸다. Kibana에는 로그량, CPU·메모리, SSH·sudo, 감사 이벤트를 조회하는 패널 7개가 있다. [Discord 봇](dke_logmanager/discord_bot.py) · [SSH 점검기](ops/ssh_watch.py) · [대시보드 정의](ops/kibana_views.py)

## 로컬에서 테스트하기

Python 3.10과 Linux x86-64 기준이다. 단위 테스트는 네트워크 응답을 대체해 실행하므로 클러스터, 모델 파일, 유료 API 키 없이 실행할 수 있다.

```bash
python3.10 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m unittest discover -s tests
```

별도 검색 평가에는 익명화한 운영 사례 6개와 합성 사례 10개, 관련도 판정을 포함한 질의 30개가 있다. 배포 후 `bash ops/serve.sh`로 API를 포워딩하고 다른 터미널에서 `python3 ops/evaluate.py`를 실행하면 BM25·벡터·하이브리드의 nDCG@5, 상위 3개 정답 포함 횟수, p95 응답 시간을 비교할 수 있다. 이 평가는 고정 사례집을 대상으로 하며, 운영 로그 RAG는 노드에서 수집한 이벤트에서 근거를 찾는다. [평가 질의](data/queries.json) · [평가 스크립트](ops/evaluate.py)

## Kubernetes 배포 예제

예제는 관리 노드 `mn`과 워커 `sn01`~`sn08`을 전제로 한다. `sn01`은 Elasticsearch와 모델 자산용 로컬 PV, `sn02`는 Kibana, `sn03`~`sn05`는 Kafka 브로커에 사용한다. Elasticsearch는 단일 인스턴스다. 다른 토폴로지에 적용할 때는 노드 이름, 배치 조건, 볼륨과 Linux 로그 읽기 권한을 환경에 맞춘다. Kubernetes 명령에는 현재 kubectl 컨텍스트를 사용한다. [RBAC와 PV](ops/bootstrap.yaml) · [Elasticsearch와 네트워크 정책](ops/storage.yaml)

1. 클러스터에서 노드별 저장 공간을 준비한다. `/var/lib/dke-logmanager` 아래에 모든 노드는 `fluent-state`, 자산 노드는 `es-data`·`assets`, 각 브로커는 `kafka-data`, 관리 노드는 `ssh-public` 디렉터리가 필요하다. 상태와 데이터 디렉터리는 해당 워크로드의 UID(예제에서 1000)로 쓰고, 모델 자산과 SSH 스냅샷은 소비하는 Pod가 읽을 수 있도록 설정한다.
2. Python 3.10, JDK 17, Maven이 있는 Linux에서 `bash ops/assets.sh`, `bash ops/build-streams.sh`를 실행한다. Discord 봇을 배포할 때는 `bash ops/discord-assets.sh`도 실행한다. 기본 출력 경로는 `~/.cache/dke-logmanager/assets`이며 `DKE_ASSETS_DIR`로 바꿀 수 있다. 이 디렉터리의 내용물을 자산 PV에 복사한다.
3. 새 Kafka 클러스터용 UUID를 `python3 -c 'import uuid; print(uuid.uuid4())'`로 한 번 생성하고 `DKE_KAFKA_CLUSTER_UUID` 환경변수로 설정한다. 같은 브로커 볼륨을 재사용할 때는 최초 UUID를 사용한다. 아래 순서로 실행한다.

```bash
kubectl apply -f ops/bootstrap.yaml
bash ops/base.sh
kubectl -n dke-logmanager rollout status deployment/es
bash ops/sensor.sh
python3 ops/kafka.py
python3 ops/collector.py
python3 ops/streams.py
python3 ops/deploy.py
python3 ops/kibana.py
```

호스트 감사를 사용할 때는 Debian 계열 Linux의 journald·audit 접근 권한을 확인하고, 자신의 Ansible 인벤토리 경로를 인자로 넘겨 `bash ops/install-host-audit.sh <inventory-path>`를 실행한다. `python3 ops/host-collector.py`로 호스트 수집기를 배포한다. [Auditbeat 설정](pipeline/host/auditbeat.yml)

OpenAI 답변을 활성화하려면 `python3 ops/openai-key.py`에 프로젝트 API 키를 입력한다. Discord는 `python3 ops/discord-deploy.py`와 `python3 ops/discord-setup.py`로 연결한다. 키와 웹후크는 터미널의 숨김 입력을 거쳐 Secret에 등록한다. 관리 노드에서 SSH 점검까지 사용할 때는 시스템 Python에 Paramiko를 설치하고, 노드들의 신뢰한 호스트 키를 점검 계정의 `known_hosts`에 준비한다. `~/.config/dke-logmanager/ssh-watch.env`에 `DKE_SSH_HOST`와 `DKE_SSH_BASE_PORT`를 지정하고 `bash ops/ssh-timer.sh`를 실행한다. 시작 포트부터 연속 9개를 검사한다. 스냅샷 경로를 바꾸려면 타이머 환경 파일과 배포 환경 모두에 같은 `DKE_SSH_SNAPSHOT_DIR`를 설정한다.

## 배포 후 조회

```bash
python3 ops/query.py '현재 Ready가 아닌 노드가 있어?' --status
python3 ops/query.py '최근 2시간 SN07에서 어떤 오류가 반복됐어?' --no-llm
python3 ops/query.py --coverage
bash ops/kibana-open.sh
```

`/search`는 검색 결과와 근거를, `/ask`는 자연어 답변과 인용을 제공한다. `/logs/groups/{id}/events`에서 원본 이벤트를 페이지별로 확인할 수 있다. `--no-llm`은 검색·집계만으로 답한다. 기존 인덱스에 묶음별 벡터가 있으면 `python3 ops/patterns.py`로 패턴 공유 방식으로 전환할 수 있다.

랩의 기존 로그 수집·시각화 구상은 선행 프로젝트를 참고했다. [LogManager-DKE](https://github.com/Hungry-Potato/LogManager-DKE)
