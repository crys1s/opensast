#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void copies(char *out, const char *in, char **argv) {
    strcpy(out, argv[1]);                 /* HIGH */
    sprintf(out, "%s/x", getenv("HOME")); /* HIGH */
    strcpy(out, in);                      /* MEDIUM */
    sprintf(out, "%s/", in);              /* MEDIUM */
    strcat((char *)out, (char *)in);      /* MEDIUM */
}
