#include <stdlib.h>
#include <stdio.h>
#include "stb_tilemap_editor_api.h"

static stbte_draw_rect_callback stbte__draw_rect_cb;
static stbte_draw_tile_callback stbte__draw_tile_cb;

void stbte_set_draw_callbacks(stbte_draw_rect_callback draw_rect, stbte_draw_tile_callback draw_tile)
{
    stbte__draw_rect_cb = draw_rect;
    stbte__draw_tile_cb = draw_tile;
}

#define STBTE_DRAW_RECT(x0, y0, x1, y1, color) do { if (stbte__draw_rect_cb) stbte__draw_rect_cb(x0, y0, x1, y1, color); } while (0)
#define STBTE_DRAW_TILE(x0, y0, id, highlight, data) do { if (stbte__draw_tile_cb) stbte__draw_tile_cb(x0, y0, id, highlight, data); } while (0)
#define STB_TILEMAP_EDITOR_IMPLEMENTATION
#include "stb_tilemap_editor.h"
