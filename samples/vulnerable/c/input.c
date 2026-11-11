#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[64];
    char cmd[128];
    gets(buf);
    strcpy(cmd, argv[1]);
    printf(buf);
    sprintf(cmd, "ls %s", argv[1]);
    system(cmd);
    printf("%s\n", buf);
    return 0;
}
