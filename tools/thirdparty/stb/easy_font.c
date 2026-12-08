#include <stddef.h>
#define stb_easy_font_print   stb__easy_font_print
#define stb_easy_font_width   stb__easy_font_width
#define stb_easy_font_height  stb__easy_font_height
#define stb_easy_font_spacing stb__easy_font_spacing
#include "stb_easy_font.h"
#undef stb_easy_font_print
#undef stb_easy_font_width
#undef stb_easy_font_height
#undef stb_easy_font_spacing
#include "stb_easy_font_api.h"

int stb_easy_font_print(float x, float y, char *text, unsigned char color[4], void *vertex_buffer, int vbuf_size)
{
    return stb__easy_font_print(x, y, text, color, vertex_buffer, vbuf_size);
}

int stb_easy_font_width(char *text) { return stb__easy_font_width(text); }
int stb_easy_font_height(char *text) { return stb__easy_font_height(text); }
void stb_easy_font_spacing(float spacing) { stb__easy_font_spacing(spacing); }
