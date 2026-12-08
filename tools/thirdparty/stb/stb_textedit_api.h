// stb_textedit compiled once for any string: the string is a table of callbacks, characters are ints,
// and the static API is exported under its usual names.
#ifndef STB_TEXTEDIT_API_H
#define STB_TEXTEDIT_API_H

#define STB_TEXTEDIT_CHARTYPE int
#include "stb_textedit.h"

#define STB_TEXTEDIT_K_SHIFT     0x20000000
#define STB_TEXTEDIT_K_LEFT      0x10001
#define STB_TEXTEDIT_K_RIGHT     0x10002
#define STB_TEXTEDIT_K_UP        0x10003
#define STB_TEXTEDIT_K_DOWN      0x10004
#define STB_TEXTEDIT_K_PGUP      0x10005
#define STB_TEXTEDIT_K_PGDOWN    0x10006
#define STB_TEXTEDIT_K_LINESTART 0x10007
#define STB_TEXTEDIT_K_LINEEND   0x10008
#define STB_TEXTEDIT_K_TEXTSTART 0x10009
#define STB_TEXTEDIT_K_TEXTEND   0x1000A
#define STB_TEXTEDIT_K_DELETE    0x1000B
#define STB_TEXTEDIT_K_BACKSPACE 0x1000C
#define STB_TEXTEDIT_K_UNDO      0x1000D
#define STB_TEXTEDIT_K_REDO      0x1000E
#define STB_TEXTEDIT_K_INSERT    0x1000F
#define STB_TEXTEDIT_K_WORDLEFT  0x10010
#define STB_TEXTEDIT_K_WORDRIGHT 0x10011

typedef struct STB_TexteditString
{
    void *user;
    int (*length)(void *user);
    int (*get_char)(void *user, int index);
    float (*get_width)(void *user, int line_start, int index);
    void (*layout_row)(StbTexteditRow *row, void *user, int line_start);
    void (*delete_chars)(void *user, int index, int count);
    int (*insert_chars)(void *user, int index, const int *chars, int count);
} STB_TexteditString;

void stb_textedit_initialize_state(STB_TexteditState *state, int is_single_line);
void stb_textedit_click(STB_TexteditString *str, STB_TexteditState *state, float x, float y);
void stb_textedit_drag(STB_TexteditString *str, STB_TexteditState *state, float x, float y);
int stb_textedit_cut(STB_TexteditString *str, STB_TexteditState *state);
int stb_textedit_paste(STB_TexteditString *str, STB_TexteditState *state, const int *text, int len);
void stb_textedit_char(STB_TexteditString *str, STB_TexteditState *state, int ch);
void stb_textedit_text(STB_TexteditString *str, STB_TexteditState *state, const int *text, int text_len);
void stb_textedit_key(STB_TexteditString *str, STB_TexteditState *state, int key);

#endif
