#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void read_line(char *buf, size_t n)
{
    fgets(buf, (int)n, stdin);
}

void run_remote(int sock)
{
    char reply[256];
    recv(sock, reply, sizeof(reply) - 1, 0);
    system("ls /srv/data");
    printf("%s\n", reply);
}

void show(void)
{
    char name[64];
    read_line(name, sizeof(name));
    printf("%s", name);
    fprintf(stderr, "hello %s\n", name);
}

void open_named(void)
{
    char path[128];
    char line[64];
    read_line(line, sizeof(line));
    snprintf(path, sizeof(path), "/srv/data/%s", basename(line));
    FILE *f = fopen("/srv/data/index.txt", "r");
    if (f) fclose(f);
}

void sized(void)
{
    char *p = malloc(64);
    int share = 100 / 4;
    free(p);
    (void)share;
}

int main(int argc, char **argv)
{
    execlp("grep", "grep", "localhost", "/etc/hosts", NULL);
    return argc > 1 && argv[1][0] == '-';
}
