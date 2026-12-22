/* Control: an ordinary little program. */
#include <stdio.h>
#include <stdlib.h>
int main(int c, char **v) {
    double sum = 0; int n = 0;
    for (int i = 1; i < c; i++, n++) sum += atof(v[i]);
    printf("count %d, mean %.2f\n", n, n ? sum / n : 0.0);
    return 0;
}
