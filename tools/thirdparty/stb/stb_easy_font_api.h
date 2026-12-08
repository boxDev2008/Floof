// Exported versions of stb_easy_font's static functions, so they can live in libstb.a.
#ifndef STB_EASY_FONT_API_H
#define STB_EASY_FONT_API_H

int stb_easy_font_print(float x, float y, char *text, unsigned char color[4], void *vertex_buffer, int vbuf_size);
int stb_easy_font_width(char *text);
int stb_easy_font_height(char *text);
void stb_easy_font_spacing(float spacing);

#endif
