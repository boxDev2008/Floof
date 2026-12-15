// Libraries compiled against glibc 2.38+ headers call the C23 variants of the scanf and strto* families, which older
// glibc lacks. They only add the 0b prefix for binary numbers, so forwarding to the classic functions is safe.
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

int __isoc23_vsscanf(const char* s, const char* fmt, va_list ap) { return vsscanf(s, fmt, ap); }
int __isoc23_vfscanf(FILE* f, const char* fmt, va_list ap) { return vfscanf(f, fmt, ap); }
int __isoc23_vscanf(const char* fmt, va_list ap) { return vscanf(fmt, ap); }
int __isoc23_sscanf(const char* s, const char* fmt, ...) { va_list ap; va_start(ap, fmt); int r = vsscanf(s, fmt, ap); va_end(ap); return r; }
int __isoc23_fscanf(FILE* f, const char* fmt, ...) { va_list ap; va_start(ap, fmt); int r = vfscanf(f, fmt, ap); va_end(ap); return r; }
int __isoc23_scanf(const char* fmt, ...) { va_list ap; va_start(ap, fmt); int r = vscanf(fmt, ap); va_end(ap); return r; }
long __isoc23_strtol(const char* s, char** end, int base) { return strtol(s, end, base); }
unsigned long __isoc23_strtoul(const char* s, char** end, int base) { return strtoul(s, end, base); }
long long __isoc23_strtoll(const char* s, char** end, int base) { return strtoll(s, end, base); }
unsigned long long __isoc23_strtoull(const char* s, char** end, int base) { return strtoull(s, end, base); }
intmax_t __isoc23_strtoimax(const char* s, char** end, int base) { return strtoimax(s, end, base); }
uintmax_t __isoc23_strtoumax(const char* s, char** end, int base) { return strtoumax(s, end, base); }
long __isoc23_wcstol(const wchar_t* s, wchar_t** end, int base) { return wcstol(s, end, base); }
unsigned long __isoc23_wcstoul(const wchar_t* s, wchar_t** end, int base) { return wcstoul(s, end, base); }
long long __isoc23_wcstoll(const wchar_t* s, wchar_t** end, int base) { return wcstoll(s, end, base); }
unsigned long long __isoc23_wcstoull(const wchar_t* s, wchar_t** end, int base) { return wcstoull(s, end, base); }
