#pragma once
#include <pcap.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* 1. Ethernet Header (14 Bytes) */
struct ethheader {
    u_char  ether_dhost[6]; /* 목적지 MAC 주소 */
    u_char  ether_shost[6]; /* 출발지 MAC 주소 */
    u_short ether_type;     /* 프로토콜 타입 (ex. 0x0800 = IP) */
};

/* 2. IP Header */
struct ipheader {
    unsigned char      iph_ihl:4, iph_ver:4; /* 헤더 길이(IHL) 및 버전 */
    unsigned char      iph_tos;
    unsigned short int iph_len;
    unsigned short int iph_ident;
    unsigned short int iph_flag:3, iph_offset:13;
    unsigned char      iph_ttl;
    unsigned char      iph_protocol;         /* 상위 프로토콜 (ex. TCP = 6) */
    unsigned short int iph_chksum;
    struct  in_addr    iph_sourceip;         /* 출발지 IP 주소 */
    struct  in_addr    iph_destip;           /* 목적지 IP 주소 */
};

/* 3. TCP Header */
struct tcpheader {
    u_short tcp_sport;           /* 출발지 포트 번호 */
    u_short tcp_dport;           /* 목적지 포트 번호 */
    u_int   tcp_seq;
    u_int   tcp_ack;
    u_char  tcp_x2:4, tcp_off:4; /* 데이터 오프셋 (TCP 헤더 길이) */
    u_char  tcp_flags;
    u_short tcp_win;
    u_short tcp_sum;
    u_short tcp_urp;
};
