# 보고서, 기록, 스크립트

## 보고서

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # 마지막 스캔으로
aurecon report 3f9a -o report.html --open
```

| 확장자 | 용도 |
|---|---|
| `.html` | 사람: 나무, 지도, 필터가 있는 파일 하나. 어떤 브라우저에서나, 오프라인으로도 열립니다 |
| `.md`, `.txt` | 메모, 이슈, 메일 |
| `.csv` | 스프레드시트 |
| `.sarif` | GitHub 코드 스캐닝과 그 밖의 개발자 도구 |
| `.json`, `.jsonl` | 프로그램 |

대상이 여러 개면 파일도 대상마다 따로 만들어집니다: `report-example.com.html` 등.

## 되돌아보기

```
aurecon scans                # 모든 스캔
aurecon scans example.com
aurecon show                 # 마지막 스캔
aurecon show 3f9a --all      # 나무 전체. 번호의 앞부분만으로 충분
aurecon show -k endpoint     # 한 종류만
aurecon diff                 # 이전 스캔 이후 달라진 것
aurecon scans --delete 3f9a
```

## 다른 도구에 줄 값

`--print`는 한 줄에 값 하나만 쓰고 다른 것은 쓰지 않습니다:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live`는 응답한 사이트를 뜻합니다. `--json`은 일이 생기는 즉시 한 줄에 JSON 객체 하나씩
내보냅니다.

## 파이프라인에서

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y`는 대상을 시험해도 된다는 뜻이므로 아무것도 묻지 않습니다. 종료 코드는 다음과 같습니다:

| 코드 | 뜻 |
|---|---|
| 0 | 완료 |
| 1 | 실패 |
| 2 | 명령을 잘못 사용했거나 목록에 대상이 아닌 것이 있음. 나머지는 그대로 스캔합니다 |
| 3 | `--fail-on`만큼 심각하거나 더 심각한 발견 사항 |
| 130 | Ctrl+C로 멈춤. 그때까지 찾은 것은 보관됩니다 |
