#include "stb_textedit_api.h"

#define STB_TEXTEDIT_STRING STB_TexteditString
#define STB_TEXTEDIT_STRINGLEN(s) ((s)->length((s)->user))
#define STB_TEXTEDIT_GETCHAR(s, i) ((s)->get_char((s)->user, (i)))
#define STB_TEXTEDIT_GETWIDTH(s, n, i) ((s)->get_width((s)->user, (n), (i)))
#define STB_TEXTEDIT_LAYOUTROW(r, s, n) ((s)->layout_row((r), (s)->user, (n)))
#define STB_TEXTEDIT_DELETECHARS(s, i, n) ((s)->delete_chars((s)->user, (i), (n)))
#define STB_TEXTEDIT_INSERTCHARS(s, i, c, n) ((s)->insert_chars((s)->user, (i), (c), (n)))
#define STB_TEXTEDIT_NEWLINE '\n'
#define STB_TEXTEDIT_IS_SPACE(c) ((c) == ' ' || (c) == '\t' || (c) == '\n' || (c) == '\r')

#define stb_textedit_initialize_state stb__textedit_initialize_state
#define stb_textedit_click stb__textedit_click
#define stb_textedit_drag stb__textedit_drag
#define stb_textedit_cut stb__textedit_cut
#define stb_textedit_paste stb__textedit_paste
#define stb_textedit_char stb__textedit_char
#define stb_textedit_text stb__textedit_text
#define stb_textedit_key stb__textedit_key
#define STB_TEXTEDIT_IMPLEMENTATION
#include "stb_textedit.h"
#undef stb_textedit_initialize_state
#undef stb_textedit_click
#undef stb_textedit_drag
#undef stb_textedit_cut
#undef stb_textedit_paste
#undef stb_textedit_char
#undef stb_textedit_text
#undef stb_textedit_key

void stb_textedit_initialize_state(STB_TexteditState *state, int is_single_line) { stb__textedit_initialize_state(state, is_single_line); }
void stb_textedit_click(STB_TexteditString *str, STB_TexteditState *state, float x, float y) { stb__textedit_click(str, state, x, y); }
void stb_textedit_drag(STB_TexteditString *str, STB_TexteditState *state, float x, float y) { stb__textedit_drag(str, state, x, y); }
int stb_textedit_cut(STB_TexteditString *str, STB_TexteditState *state) { return stb__textedit_cut(str, state); }
int stb_textedit_paste(STB_TexteditString *str, STB_TexteditState *state, const int *text, int len) { return stb__textedit_paste(str, state, text, len); }
void stb_textedit_char(STB_TexteditString *str, STB_TexteditState *state, int ch) { stb__textedit_char(str, state, ch); }
void stb_textedit_text(STB_TexteditString *str, STB_TexteditState *state, const int *text, int text_len) { stb__textedit_text(str, state, text, text_len); }
void stb_textedit_key(STB_TexteditString *str, STB_TexteditState *state, int key) { stb__textedit_key(str, state, key); }
