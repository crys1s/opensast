#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef _WIN32
#define RUN _wsystem
#else
#define RUN system
#endif

static void read_line(char *buf, size_t n)
{
    fgets(buf, (int)n, stdin);
}

void run_remote(int sock)
{
    char cmd[256] = "ls ";
    size_t len = strlen(cmd);
    recv(sock, cmd + len, sizeof(cmd) - len - 1, 0);
    RUN(cmd); // expect: SAST-CMDI-001
}

void show(void)
{
    char name[64];
    read_line(name, sizeof(name));
    printf(name); // expect: SAST-MEM-002
}

void open_named(void)
{
    char path[128];
    char line[64];
    read_line(line, sizeof(line));
    snprintf(path, sizeof(path), "/srv/data/%s", line);
    FILE *f = fopen(path, "r"); // expect: SAST-PATH-001
    if (f) fclose(f);
}

void sized(void)
{
    char line[16];
    read_line(line, sizeof(line));
    int n = atoi(line);
    char *p = malloc(n); // expect: SAST-ALLOC-001
    int share = 100 / n; // expect: SAST-MEM-007
    free(p);
    (void)share;
}

int main(int argc, char **argv)
{
    execlp("grep", "grep", argv[1], "/etc/hosts", NULL); // expect: SAST-CMDI-001
    return 0;
}
