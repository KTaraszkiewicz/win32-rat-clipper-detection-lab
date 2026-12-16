// Benign Winsock TCP echo client used as a False Positive baseline for YARA & static triage.
#include <winsock2.h>
#include <stdio.h>

int main() {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(8080);
    connect(s, (struct sockaddr*)&addr, sizeof(addr));
    const char* msg = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    send(s, msg, 39, 0);
    char buf[256];
    recv(s, buf, sizeof(buf), 0);
    closesocket(s);
    WSACleanup();
    return 0;
}
