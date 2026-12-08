// stb_tilemap_editor draws through STBTE_DRAW_RECT and STBTE_DRAW_TILE; libstb.a routes them to these callbacks.
#ifndef STB_TILEMAP_EDITOR_API_H
#define STB_TILEMAP_EDITOR_API_H

#include "stb_tilemap_editor.h"

typedef void (*stbte_draw_rect_callback)(int x0, int y0, int x1, int y1, unsigned int color);
typedef void (*stbte_draw_tile_callback)(int x0, int y0, unsigned short id, int highlight, float *data);

void stbte_set_draw_callbacks(stbte_draw_rect_callback draw_rect, stbte_draw_tile_callback draw_tile);

#endif
