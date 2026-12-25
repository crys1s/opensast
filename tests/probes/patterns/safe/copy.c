#include <stdio.h>
#include <string.h>

/* Constant text and numbers have a length the programmer can count. */
void constants(char *out, int n, double d) {
    strcpy(out, "null");
    sprintf(out, "%d", n);
    sprintf((char *)out, "%1.17g", d);
    sprintf(out, "%i.%i.%i", 1, 2, 3);
    strcat(out, "]");
}
