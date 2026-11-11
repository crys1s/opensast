/* Deliberately vulnerable C: one example per CWE on the Mend list for C/C++. */
#include <dlfcn.h>
#include <ldap.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void handle(int argc, char **argv, sqlite3 *db, LDAP *ld) {
    char name[64];
    char query[256];
    char filter[128];
    char *password = malloc(64);

    strcpy(name, argv[1]);                                   /* CWE-121 / CWE-787 */
    FILE *f = fopen(argv[2], "r");                           /* CWE-22 */
    system(argv[3]);                                         /* CWE-78 */
    sprintf(query, "SELECT * FROM users WHERE name='%s'", argv[1]);
    sqlite3_exec(db, query, NULL, NULL, NULL);               /* CWE-89 */
    snprintf(filter, sizeof filter, "(uid=%s)", argv[1]);
    ldap_search_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL);  /* CWE-90 */
    void *lib = dlopen(argv[4], RTLD_NOW);                   /* CWE-114 */
    printf(argv[1]);                                         /* CWE-134 */

    int n = atoi(argv[5]);
    char *items = malloc(n * sizeof(int));                   /* CWE-190 / CWE-789 */
    int total = 100 / n;                                     /* CWE-369 */
    printf("%c\n", name[n]);                                 /* CWE-125 */
    name[n] = 0;                                             /* CWE-787 */
    size_t len = strlen(name) - 1;                           /* CWE-191 */

    char line[32];
    gets(line);                                              /* CWE-242 */
    char *tok = strtok(line, " ");                           /* CWE-676 */

    if (access(argv[2], W_OK) == 0) {
        FILE *out = fopen(argv[2], "w");                     /* CWE-367 */
        fclose(out);
    }

    free(items);
    printf("%d\n", items[0]);                                /* CWE-416 */
    free(password);                                          /* CWE-244 */
    free(items);                                             /* CWE-415 */
    (void)f; (void)lib; (void)total; (void)len; (void)tok;
}
