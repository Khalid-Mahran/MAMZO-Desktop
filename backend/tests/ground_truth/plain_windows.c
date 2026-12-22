/* Control: an ordinary little program. */
#include <stdio.h>
#include <stdlib.h>
int main(int c, char **v) { double k = c > 1 ? atof(v[1]) : 1; printf("%.2f km = %.2f miles\n", k, k * 0.621371); return 0; }
