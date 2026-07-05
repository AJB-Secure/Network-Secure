#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pcap.h>
#include "myheader.h" // 직접 만든 구조체 틀 가져오기

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    // 1. 이더넷 헤더 파싱 (14바이트 고정)
    struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) == 0x0800) { // IP 패킷인지 확인
        
        // 2. IP 헤더 파싱 및 길이 계산
        struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
        int ip_header_len = ip->iph_ihl * 4; // ★ 과제 핵심 힌트 적용

        if (ip->iph_protocol == IPPROTO_TCP) { // 과제 조건: TCP 프로토콜만 분석
            
            // 3. TCP 헤더 파싱 및 길이 계산
            struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);
            int tcp_header_len = tcp->tcp_off * 4; // ★ 과제 핵심 힌트 적용

            // 4. 정보 출력 (MAC, IP, Port)
            printf("\n======= [TCP Packet Captured] =======\n");
            printf("Ethernet | SRC MAC: %02x:%02x:%02x:%02x:%02x:%02x -> DST MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2], eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5],
                   eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2], eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

            printf("      IP | SRC IP: %s -> ", inet_ntoa(ip->iph_sourceip));
            printf("DST IP: %s\n", inet_ntoa(ip->iph_destip));

            printf("     TCP | SRC Port: %d -> DST Port: %d\n", ntohs(tcp->tcp_sport), ntohs(tcp->tcp_dport));

            // 5. HTTP Message (Payload) 추출 및 출력
            int total_headers_size = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
            int payload_length = header->caplen - total_headers_size;

            if (payload_length > 0) {
                const u_char *payload = packet + total_headers_size;
                printf(" Payload | (%d bytes):\n", payload_length);
                for (int i = 0; i < payload_length; i++) {
                    if (isprint(payload[i])) { // 읽을 수 있는 글자만 출력
                        printf("%c", payload[i]);
                    } else {
                        printf("."); // 깨지는 글자는 점으로 대체
                    }
                }
                printf("\n");
            }
            printf("=====================================\n");
        }
    }
}

int main() {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    
    // 과제 조건: TCP 만 캡처
    char filter_exp[] = "tcp"; 
    bpf_u_int32 net = 0;

    // 환경 최적화: WSL2 환경에 맞춰 인터페이스 eth0으로 설정
    handle = pcap_open_live("eth0", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device eth0: %s\n", errbuf);
        return 2;
    }

    // BPF 필터 컴파일 및 적용
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }

    // 패킷 캡처 무한 루프 시작
    printf("Sniffing on eth0... (Waiting for TCP packets)\n");
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}
