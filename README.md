# Network-Secure

libpcap으로 만든 TCP 패킷 스니퍼. 화이트햇 스쿨 4기 네트워크 보안 과제.

- BPF 필터(`tcp`)로 TCP 패킷만 캡처
- 직접 정의한 구조체(`myheader.h`)로 Ethernet → IP → TCP 헤더를 파싱하고, IP 헤더 길이(IHL)와 TCP 데이터 오프셋으로 가변 길이 계산
- 출발지/목적지 MAC, IP, 포트 출력
- 페이로드(HTTP 메시지 등)는 출력 가능한 문자만 표시

## 빌드 / 실행

```
gcc sniff_improved.c -o sniff -lpcap
sudo ./sniff
```

WSL2 환경 기준이라 인터페이스는 `eth0`으로 고정되어 있다.
