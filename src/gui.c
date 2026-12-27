#define _XOPEN_SOURCE 700
/* gui.c — ATLAS-Sigil desktop shell, cyber backdrop/animation, shared
 * widgets and the legacy v0.1 Encrypt/Decrypt flow.
 *
 * The v2 pages live in gui_v2.c.  Everything is linked directly against the
 * from-scratch engine; nothing here shells out to the CLI. */
#include "gui.h"

#include "engine.h"
#include "message.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef SIGIL_VERSION
#define SIGIL_VERSION "0.9.0"
#endif

#if GLIB_CHECK_VERSION(2, 74, 0)
#define SIGIL_APP_FLAGS G_APPLICATION_DEFAULT_FLAGS
#else
#define SIGIL_APP_FLAGS G_APPLICATION_FLAGS_NONE
#endif

#define SG_PI 3.14159265358979323846
#define SGUI_TICK_MS 33u
#define SGUI_BG_NODES 20
#define SGUI_BG_ROWS 8
#define SGUI_BG_GLYPH_STEP 18
#define SGUI_BG_MAX_DIRTY 256

static const char *const NAV_NAMES[SGUI_PAGE_COUNT] = {
    "legacy", "seal", "open", "sign", "verify", "keys", "inspect"
};
static const char *const NAV_LABELS[SGUI_PAGE_COUNT] = {
    "01  Legacy", "02  Seal", "03  Open", "04  Sign", "05  Verify",
    "06  Keys", "07  Inspect"
};

/* Palette: near-black space, cyan electric edges, blue/purple signal accents. */
static const char *APP_CSS =
    "#sigil-window, window.sigil-window { background-color: transparent;"
    "  background-image: none; color: #e6f4ff; }\n"
    "headerbar.sigil-header { background-image: none; background-color: #070c15;"
    "  border-bottom: 1px solid #123248; box-shadow: none; min-height: 56px;"
    "  padding: 0 8px; }\n"
    "headerbar.sigil-header windowcontrols button { color: #cfeaff;"
    "  background-image: none; background-color: transparent; border: 1px solid transparent;"
    "  box-shadow: none; min-width: 26px; min-height: 26px; padding: 2px; }\n"
    "headerbar.sigil-header windowcontrols button:hover { background-color: rgba(53,224,255,0.12);"
    "  border-color: rgba(53,224,255,0.35); }\n"
    ".sigil-header-title { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-weight: 700; font-size: 13pt; color: #e6f4ff; }\n"
    ".sigil-header-sub { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 8pt; color: #7f9dba; }\n"
    ".sigil-pill { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-weight: 700; font-size: 8pt; color: #52f2b0; padding: 4px 10px;"
    "  border: 1px solid rgba(82,242,176,0.45); border-radius: 999px;"
    "  background-color: rgba(82,242,176,0.07); }\n"
    ".shell { background-color: transparent; }\n"
    ".sidebar { background-color: #060d17;"
    "  border-right: 1px solid rgba(53,224,255,0.16); padding: 18px 12px 14px 12px; }\n"
    ".brand-eyebrow { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 8.5pt; font-weight: 700; color: #35e0ff; }\n"
    ".brand-title { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 22pt; font-weight: 700; color: #f2fbff; }\n"
    ".brand-sub { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 7.5pt; color: #6f8da8; }\n"
    ".nav-section { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 8pt; font-weight: 700; color: #4f7898; padding: 8px 8px 4px 8px; }\n"
    "button.sigil-nav { background-image: none; background-color: transparent;"
    "  color: #96b3cc; border: 1px solid transparent; border-left: 3px solid transparent;"
    "  border-radius: 8px; padding: 9px 11px; box-shadow: none; text-shadow: none;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 9.5pt; font-weight: 600; }\n"
    "button.sigil-nav:hover { background-color: rgba(53,224,255,0.07); color: #d9efff;"
    "  border-color: rgba(53,224,255,0.18); border-left-color: rgba(53,224,255,0.45); }\n"
    "button.sigil-nav.active { background-image: linear-gradient(90deg,"
    "  rgba(53,224,255,0.18), rgba(74,140,255,0.04)); color: #eaffff;"
    "  border-color: rgba(53,224,255,0.36); border-left: 3px solid #35e0ff; }\n"
    ".sidebar-foot { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 7.5pt; color: #5d7b96; }\n"
    ".main-area { padding: 16px 20px 8px 20px; background-color: transparent; }\n"
    ".page-scroll, .page-scroll viewport { background-color: transparent; border: none; }\n"
    ".page-content { padding: 2px 4px 18px 2px; }\n"
    ".eyebrow { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 8.5pt; font-weight: 700; color: #35e0ff; }\n"
    ".page-title { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 19pt; font-weight: 700; color: #f0faff; }\n"
    ".page-sub { font-size: 9.5pt; color: #8ba9c4; }\n"
    ".card { background-color: #08111d; border: 1px solid rgba(53,224,255,0.20);"
    "  border-radius: 14px; padding: 14px 16px; box-shadow: 0 0 22px rgba(0,0,0,0.20); }\n"
    ".seed-card { background-color: #08111d; border: 1px solid rgba(53,224,255,0.22);"
    "  border-radius: 12px; padding: 11px 14px; }\n"
    ".card-title { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-weight: 700; font-size: 11pt; color: #d4edff; }\n"
    ".card-hint { color: #7e9bb6; font-size: 8.5pt; }\n"
    ".field-label { font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace;"
    "  font-size: 8.5pt; font-weight: 700; color: #7fb4d6; }\n"
    ".section-title { font-weight: 700; font-size: 12pt; color: #cfeaff; }\n"
    ".dim { color: #7e9bb6; font-size: 9pt; }\n"
    ".seed-ok { color: #52f2b0; font-size: 9pt; }\n"
    ".seed-bad { color: #ff8295; font-size: 9pt; }\n"
    "entry.sigil-entry { background-color: rgba(4,10,18,0.92); background-image: none;"
    "  color: #e6f4ff; border: 1px solid #1c3a55; border-radius: 9px; padding: 8px 11px;"
    "  box-shadow: none; caret-color: #35e0ff;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace; font-size: 9.5pt; }\n"
    "entry.sigil-entry:focus { border-color: #35e0ff; box-shadow: 0 0 0 1px rgba(53,224,255,0.25); }\n"
    "entry.sigil-entry:disabled { color: #55708a; background-color: rgba(4,10,18,0.55);"
    "  border-color: #13283b; }\n"
    "spinbutton.sigil-spin { background-color: rgba(4,10,18,0.92); background-image: none;"
    "  border: 1px solid #1c3a55; border-radius: 9px; padding: 2px 4px; box-shadow: none;"
    "  color: #e6f4ff; }\n"
    "spinbutton.sigil-spin entry { background-color: transparent; background-image: none;"
    "  border: none; box-shadow: none; color: #e6f4ff; min-height: 26px;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace; }\n"
    "spinbutton.sigil-spin button { background-image: none; background-color: rgba(18,44,66,0.9);"
    "  border: 1px solid #1c3a55; border-radius: 6px; padding: 1px 5px; min-height: 18px;"
    "  min-width: 20px; color: #a8d8f2; box-shadow: none; }\n"
    "combobox.sigil-combo button { background-image: linear-gradient(180deg,"
    "  rgba(11,25,41,0.95), rgba(6,14,24,0.95)); color: #d8eeff; border: 1px solid #24506f;"
    "  border-radius: 9px; padding: 7px 12px; box-shadow: none; text-shadow: none;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace; font-size: 9.5pt; }\n"
    "combobox.sigil-combo button:hover { border-color: #35e0ff; }\n"
    "button { background-image: linear-gradient(180deg, rgba(20,42,64,0.95), rgba(11,25,41,0.95));"
    "  color: #d8eeff; border: 1px solid #24506f; border-radius: 9px; padding: 7px 14px;"
    "  box-shadow: none; text-shadow: none;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", monospace; font-size: 9.5pt; }\n"
    "button:hover { border-color: #35e0ff; color: #ffffff;"
    "  background-image: linear-gradient(180deg, rgba(28,60,88,0.98), rgba(14,34,54,0.98)); }\n"
    "button:active { background-image: none; background-color: #12324a; }\n"
    "button:disabled { color: #56718b; background-image: none;"
    "  background-color: rgba(10,20,32,0.7); border-color: #152b3f; }\n"
    "button.primary { background-image: linear-gradient(135deg, #1b9bd8, #35e0ff);"
    "  color: #031019; border-color: #6be9ff; font-weight: 700; padding: 9px 18px; }\n"
    "button.primary:hover { background-image: linear-gradient(135deg, #35b7ec, #7af0ff);"
    "  color: #020b12; }\n"
    "button.primary:disabled { background-image: none; background-color: #12354b;"
    "  border-color: #173c53; color: #5d7f97; }\n"
    "button.ghost { background-image: none; background-color: transparent;"
    "  border-color: rgba(53,224,255,0.24); color: #8fcbe8; padding: 7px 11px; }\n"
    "button.ghost:hover { background-color: rgba(53,224,255,0.08);"
    "  border-color: rgba(53,224,255,0.5); color: #eaffff; }\n"
    "checkbutton { color: #b8d6ec; font-size: 9.5pt; }\n"
    "notebook.sigil-tabs { background-color: transparent; }\n"
    "notebook.sigil-tabs > header { background-color: transparent; border: none; }\n"
    "notebook.sigil-tabs > header tab { background-color: transparent; border: none;"
    "  padding: 8px 18px; color: #8fa0bb; font-weight: 600; }\n"
    "notebook.sigil-tabs > header tab:hover { color: #dce7f7; }\n"
    "notebook.sigil-tabs > header tab:checked { color: #ffffff;"
    "  box-shadow: inset 0 -2px #35e0ff; }\n"
    "notebook.sigil-tabs > stack { background-color: transparent; }\n"
    ".scrolled-frame { border: 1px solid #17364f; border-radius: 11px;"
    "  background-color: #030910; }\n"
    "textview.sigil-mono { background-color: transparent; color: #dff3ff; }\n"
    "textview.sigil-mono text { background-color: transparent; color: #dff3ff;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", \"Liberation Mono\", monospace;"
    "  font-size: 9.5pt; }\n"
    "textview.sigil-mono text:disabled { background-color: transparent; color: #b9d6ec; }\n"
    ".status-bar { padding: 8px 12px; border-radius: 10px;"
    "  background-color: #060e18; border: 1px solid rgba(53,224,255,0.22);"
    "  color: #a9c7df; font-size: 9pt; }\n"
    ".status-ok { color: #52f2b0; border-color: rgba(82,242,176,0.5); }\n"
    ".status-err { color: #ff8295; border-color: rgba(255,107,129,0.55); }\n"
    ".warn { color: #e8c26e; font-size: 8.5pt; }\n"
    "scrollbar { background-color: transparent; border: none; }\n"
    "scrollbar slider { background-color: #1f4866; border-radius: 999px;"
    "  min-width: 6px; min-height: 6px; }\n"
    "scrollbar slider:hover { background-color: #35e0ff; }\n";

/* ---------- shared helpers ------------------------------------------------- */

/* Opaque panel marker for backdrop occlusion.  Stored as radius + 1 so that
 * radius 0 (square panel) is still a non-NULL marker. */
static void occ_mark(GtkWidget *widget, int radius) {
    if (widget && radius >= 0)
        g_object_set_data(G_OBJECT(widget), "sgui-occ-radius",
                          GINT_TO_POINTER(radius + 1));
}

void sgui_pulse(SigilUi *ui) {
    if (!ui) return;
    ui->pulse = 1.0;
    /* With animation running the next backdrop tick repaints only the spark
     * rectangles; when static, repaint the cached frame once. */
    if (!ui->animate) {
        ui->bg_force_full = TRUE;
        if (ui->backdrop && gtk_widget_get_mapped(ui->backdrop)) {
            gtk_widget_queue_draw(ui->backdrop);
        }
    }
}

void sgui_set_status(SigilUi *ui, const char *msg, int kind) {
    if (!ui || !ui->status) return;
    GtkStyleContext *ctx = gtk_widget_get_style_context(ui->status);
    gtk_style_context_remove_class(ctx, "status-ok");
    gtk_style_context_remove_class(ctx, "status-err");
    if (kind > 0) gtk_style_context_add_class(ctx, "status-ok");
    else if (kind < 0) gtk_style_context_add_class(ctx, "status-err");
    gtk_label_set_text(GTK_LABEL(ui->status), msg);
    sgui_pulse(ui);
}

char *sgui_view_get_text(GtkWidget *view, size_t *len_out) {
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(buf, &start, &end);
    char *text = gtk_text_buffer_get_text(buf, &start, &end, FALSE);
    if (!text) text = g_strdup("");
    if (len_out) *len_out = strlen(text);
    return text;
}

void sgui_view_set_text(GtkWidget *view, const char *text, size_t len) {
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    gint n = (len > (size_t)G_MAXINT) ? G_MAXINT : (gint)len;
    gtk_text_buffer_set_text(buf, text ? text : "", n);
}

GtkWidget *sgui_make_text_view(gboolean editable) {
    GtkWidget *view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(view), editable);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(view), editable);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(view), 10);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(view), 10);
    gtk_text_view_set_accepts_tab(GTK_TEXT_VIEW(view), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(view), "sigil-mono");
    return view;
}

GtkWidget *sgui_scrolled(GtkWidget *view, int min_height) {
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw),
                                   GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(sw), GTK_SHADOW_NONE);
    gtk_container_add(GTK_CONTAINER(sw), view);
    gtk_widget_set_hexpand(sw, TRUE);
    gtk_widget_set_vexpand(sw, TRUE);
    gtk_widget_set_size_request(sw, -1, min_height);
    gtk_style_context_add_class(gtk_widget_get_style_context(sw), "scrolled-frame");
    occ_mark(sw, 11);
    return sw;
}

GtkWidget *sgui_row_new(int spacing) {
    return gtk_box_new(GTK_ORIENTATION_HORIZONTAL, spacing);
}

GtkWidget *sgui_button_new(const char *label, const char *style_class) {
    GtkWidget *btn = gtk_button_new_with_label(label);
    if (style_class && *style_class) {
        gtk_style_context_add_class(gtk_widget_get_style_context(btn), style_class);
    }
    return btn;
}

GtkWidget *sgui_entry_new(const char *placeholder, gboolean password) {
    GtkWidget *entry = gtk_entry_new();
    if (placeholder) gtk_entry_set_placeholder_text(GTK_ENTRY(entry), placeholder);
    if (password) {
        gtk_entry_set_visibility(GTK_ENTRY(entry), FALSE);
        gtk_entry_set_input_purpose(GTK_ENTRY(entry), GTK_INPUT_PURPOSE_PASSWORD);
    }
    gtk_widget_set_hexpand(entry, TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(entry), "sigil-entry");
    return entry;
}

GtkWidget *sgui_spin_new(double min, double max, double step, double value) {
    GtkWidget *spin = gtk_spin_button_new_with_range(min, max, step);
    gtk_spin_button_set_digits(GTK_SPIN_BUTTON(spin), 0);
    gtk_spin_button_set_numeric(GTK_SPIN_BUTTON(spin), TRUE);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(spin), value);
    gtk_entry_set_width_chars(GTK_ENTRY(spin), 7);
    gtk_style_context_add_class(gtk_widget_get_style_context(spin), "sigil-spin");
    return spin;
}

guint32 sgui_spin_u32(GtkWidget *spin) {
    gdouble v = gtk_spin_button_get_value(GTK_SPIN_BUTTON(spin));
    if (!(v > 0.0)) return 0u;
    if (v > (gdouble)0xffffffffu) return 0xffffffffu;
    return (guint32)v;
}

GtkWidget *sgui_combo_new(const char *const *items, int n_items, int active) {
    GtkWidget *combo = gtk_combo_box_text_new();
    for (int i = 0; i < n_items; i++) {
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo), items[i]);
    }
    if (active >= 0 && active < n_items) {
        gtk_combo_box_set_active(GTK_COMBO_BOX(combo), active);
    }
    gtk_style_context_add_class(gtk_widget_get_style_context(combo), "sigil-combo");
    return combo;
}

GtkWidget *sgui_card_new(const char *title, const char *hint) {
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(card), "card");
    occ_mark(card, 14);
    GtkWidget *head = sgui_row_new(8);
    GtkWidget *t = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(t), 0.0f);
    gtk_widget_set_hexpand(t, TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(t), "card-title");
    gtk_box_pack_start(GTK_BOX(head), t, TRUE, TRUE, 0);
    if (hint && *hint) {
        GtkWidget *h = gtk_label_new(hint);
        gtk_label_set_xalign(GTK_LABEL(h), 1.0f);
        gtk_label_set_ellipsize(GTK_LABEL(h), PANGO_ELLIPSIZE_END);
        gtk_style_context_add_class(gtk_widget_get_style_context(h), "card-hint");
        gtk_box_pack_end(GTK_BOX(head), h, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(card), head, FALSE, FALSE, 0);
    return card;
}

GtkWidget *sgui_field_new(const char *label, GtkWidget *widget, GtkWidget *extra) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    GtkWidget *l = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(l), "field-label");
    gtk_box_pack_start(GTK_BOX(box), l, FALSE, FALSE, 0);
    GtkWidget *row = sgui_row_new(8);
    gtk_widget_set_hexpand(widget, TRUE);
    gtk_box_pack_start(GTK_BOX(row), widget, TRUE, TRUE, 0);
    if (extra) gtk_box_pack_end(GTK_BOX(row), extra, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
    return box;
}

GtkWidget *sgui_page_new(const char *eyebrow, const char *title,
                         const char *subtitle) {
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(scroll), GTK_SHADOW_NONE);
    gtk_widget_set_hexpand(scroll, TRUE);
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(scroll), "page-scroll");

    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_style_context_add_class(gtk_widget_get_style_context(body), "page-content");
    gtk_widget_set_hexpand(body, TRUE);
    gtk_widget_set_vexpand(body, TRUE);

    GtkWidget *eb = gtk_label_new(eyebrow);
    gtk_label_set_xalign(GTK_LABEL(eb), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(eb), "eyebrow");
    gtk_box_pack_start(GTK_BOX(body), eb, FALSE, FALSE, 0);

    GtkWidget *tl = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(tl), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(tl), "page-title");
    gtk_box_pack_start(GTK_BOX(body), tl, FALSE, FALSE, 0);

    GtkWidget *sub = gtk_label_new(subtitle);
    gtk_label_set_xalign(GTK_LABEL(sub), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(sub), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(sub), 92);
    gtk_style_context_add_class(gtk_widget_get_style_context(sub), "page-sub");
    gtk_box_pack_start(GTK_BOX(body), sub, FALSE, FALSE, 0);

    gtk_container_add(GTK_CONTAINER(scroll), body);
    g_object_set_data(G_OBJECT(scroll), "sgui-page-body", body);
    return scroll;
}

GtkWidget *sgui_page_body(GtkWidget *page) {
    if (!page) return NULL;
    GtkWidget *body = g_object_get_data(G_OBJECT(page), "sgui-page-body");
    if (body) return body;
    GtkWidget *child = gtk_bin_get_child(GTK_BIN(page));
    if (child && GTK_IS_VIEWPORT(child)) child = gtk_bin_get_child(GTK_BIN(child));
    return child;
}

char *sgui_entry_text_trimmed(GtkWidget *entry) {
    char *s = g_strdup(gtk_entry_get_text(GTK_ENTRY(entry)));
    g_strstrip(s);
    return s;
}

void sgui_clear_entry(GtkWidget *entry) {
    if (entry) gtk_entry_set_text(GTK_ENTRY(entry), "");
}

char *sgui_display_bytes(const uint8_t *data, size_t len, gboolean *is_hex) {
    if (is_hex) *is_hex = FALSE;
    if (len == 0) return g_strdup("");
    if (len <= (size_t)G_MAXSSIZE && memchr(data, 0, len) == NULL &&
        g_utf8_validate((const char *)data, (gssize)len, NULL)) {
        return g_strndup((const char *)data, len);
    }
    if (is_hex) *is_hex = TRUE;
    GString *s = g_string_new("Hex view (binary data):\n");
    for (size_t i = 0; i < len; i++) {
        g_string_append_printf(s, "%02x ", (unsigned)data[i]);
        if ((i + 1u) % 16u == 0 && i + 1u < len) g_string_append_c(s, '\n');
    }
    return g_string_free(s, FALSE);
}

/* ---------- file dialog and path helpers ----------------------------------- */

static void on_browse_clicked(GtkButton *btn, gpointer data) {
    SigilUi *ui = (SigilUi *)data;
    GtkWidget *entry = g_object_get_data(G_OBJECT(btn), "browse-target");
    gboolean save = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(btn), "browse-save")) != 0;
    if (!entry) return;
    const char *title = save ? "Choose output file" : "Choose input file";
    GtkWidget *dlg = gtk_file_chooser_dialog_new(
        title, GTK_WINDOW(ui->window),
        save ? GTK_FILE_CHOOSER_ACTION_SAVE : GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        save ? "_Select" : "_Open", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_modal(GTK_WINDOW(dlg), TRUE);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(dlg), TRUE);
    GtkFileChooser *fc = GTK_FILE_CHOOSER(dlg);
    gtk_file_chooser_set_local_only(fc, TRUE);
    if (save) gtk_file_chooser_set_do_overwrite_confirmation(fc, TRUE);
    const char *cur = gtk_entry_get_text(GTK_ENTRY(entry));
    if (cur && *cur) {
        if (save) {
            char *dir = g_path_get_dirname(cur);
            char *base = g_path_get_basename(cur);
            if (dir && g_file_test(dir, G_FILE_TEST_IS_DIR)) {
                gtk_file_chooser_set_current_folder(fc, dir);
            }
            if (base) gtk_file_chooser_set_current_name(fc, base);
            g_free(dir);
            g_free(base);
        } else if (g_file_test(cur, G_FILE_TEST_EXISTS)) {
            gtk_file_chooser_set_filename(fc, cur);
        }
    }
    if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_ACCEPT) {
        char *fn = gtk_file_chooser_get_filename(fc);
        if (fn) {
            gtk_entry_set_text(GTK_ENTRY(entry), fn);
            g_free(fn);
        }
    }
    gtk_widget_destroy(dlg);
}

GtkWidget *sgui_browse_button(SigilUi *ui, GtkWidget *entry, gboolean save,
                              const char *label) {
    GtkWidget *btn = sgui_button_new(label ? label : "Browse", "ghost");
    g_object_set_data(G_OBJECT(btn), "browse-target", entry);
    g_object_set_data(G_OBJECT(btn), "browse-save", GINT_TO_POINTER(save ? 1 : 0));
    g_signal_connect(btn, "clicked", G_CALLBACK(on_browse_clicked), ui);
    return btn;
}

static gssize read_some_retry(int fd, void *buf, size_t n) {
    for (;;) {
        ssize_t r = read(fd, buf, n);
        if (r < 0 && errno == EINTR) continue;
        return (gssize)r;
    }
}

int sgui_write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

int sgui_read_small_file(const char *what, const char *path, uint8_t *buf,
                         size_t cap, size_t *len_out, char *err, size_t err_n) {
    if (!what || !path || !*path || !buf || !len_out || cap == 0) {
        if (err && err_n) g_strlcpy(err, "missing file path", err_n);
        return -1;
    }
    if (err && err_n) err[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot open %s: %s", what, strerror(errno));
        return -1;
    }
    size_t got = 0;
    int rc = 0;
    while (got < cap) {
        gssize r = read_some_retry(fd, buf + got, cap - got);
        if (r < 0) {
            if (err && err_n) g_snprintf(err, err_n, "cannot read %s: %s", what, strerror(errno));
            rc = -1;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (rc == 0) {
        uint8_t extra = 0;
        gssize r = read_some_retry(fd, &extra, 1);
        if (r > 0) {
            if (err && err_n) g_snprintf(err, err_n, "%s is too large for its format", what);
            rc = -1;
        } else if (r < 0) {
            if (err && err_n) g_snprintf(err, err_n, "cannot read %s: %s", what, strerror(errno));
            rc = -1;
        }
    }
    if (close(fd) != 0 && rc == 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot close %s: %s", what, strerror(errno));
        rc = -1;
    }
    *len_out = got;
    return rc;
}

int sgui_read_prefix(const char *path, size_t cap, uint8_t **data_out,
                     size_t *len_out, uint64_t *file_size_out, char *err,
                     size_t err_n) {
    if (data_out) *data_out = NULL;
    if (len_out) *len_out = 0;
    if (file_size_out) *file_size_out = 0;
    if (err && err_n) err[0] = '\0';
    if (!path || !*path || !data_out || !len_out || cap == 0) {
        if (err && err_n) g_strlcpy(err, "missing file path", err_n);
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot open file: %s", strerror(errno));
        return -1;
    }
    struct stat st;
    uint64_t total = 0;
    if (fstat(fd, &st) == 0 && st.st_size >= 0) total = (uint64_t)st.st_size;
    uint8_t *buf = malloc(cap + 1u);
    if (!buf) {
        close(fd);
        if (err && err_n) g_strlcpy(err, "out of memory", err_n);
        return -1;
    }
    size_t got = 0;
    int rc = 0;
    while (got < cap) {
        gssize r = read_some_retry(fd, buf + got, cap - got);
        if (r < 0) {
            if (err && err_n) g_snprintf(err, err_n, "read failed: %s", strerror(errno));
            rc = -1;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (close(fd) != 0 && rc == 0) {
        if (err && err_n) g_snprintf(err, err_n, "close failed: %s", strerror(errno));
        rc = -1;
    }
    if (rc != 0) {
        free(buf);
        return -1;
    }
    buf[got] = 0;
    if (file_size_out) *file_size_out = total > 0 ? total : (uint64_t)got;
    *data_out = buf;
    *len_out = got;
    return 0;
}

static gboolean sgui_canonical_target(const char *path, char *out, size_t out_n) {
    if (!path || !*path) return FALSE;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!*base) return FALSE;
    char dir[PATH_MAX];
    if (!slash) {
        g_snprintf(dir, sizeof dir, ".");
    } else if (slash == path) {
        g_snprintf(dir, sizeof dir, "/");
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof dir) return FALSE;
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
    }
    char resolved[PATH_MAX];
    if (!realpath(dir, resolved)) return FALSE;
    int r;
    if (strcmp(resolved, "/") == 0) r = g_snprintf(out, out_n, "/%s", base);
    else r = g_snprintf(out, out_n, "%s/%s", resolved, base);
    return r >= 0 && (size_t)r < out_n;
}

/* Same rules as the CLI: existing files compare by device/inode, while
 * not-yet-created outputs compare by canonical parent directory + basename. */
gboolean sgui_paths_collide(const char *a, const char *b) {
    if (!a || !b || !*a || !*b) return FALSE;
    if (strcmp(a, b) == 0) return TRUE;
    struct stat sa, sb;
    if (stat(a, &sa) == 0 && stat(b, &sb) == 0)
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    char ca[PATH_MAX], cb[PATH_MAX];
    if (sgui_canonical_target(a, ca, sizeof ca) &&
        sgui_canonical_target(b, cb, sizeof cb) &&
        strcmp(ca, cb) == 0)
        return TRUE;
    return FALSE;
}

gboolean sgui_confirm_overwrite(SigilUi *ui, const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return TRUE;
    GtkWidget *dlg = gtk_message_dialog_new(
        GTK_WINDOW(ui->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        GTK_MESSAGE_QUESTION, GTK_BUTTONS_NONE,
        "Replace existing file?");
    gtk_window_set_title(GTK_WINDOW(dlg), "ATLAS-Sigil — confirm overwrite");
    gtk_message_dialog_format_secondary_text(
        GTK_MESSAGE_DIALOG(dlg),
        "%s\n\nThe new content will be written atomically over this file.",
        path);
    gtk_dialog_add_button(GTK_DIALOG(dlg), "_Cancel", GTK_RESPONSE_CANCEL);
    gtk_dialog_add_button(GTK_DIALOG(dlg), "_Replace", GTK_RESPONSE_ACCEPT);
    gtk_dialog_set_default_response(GTK_DIALOG(dlg), GTK_RESPONSE_CANCEL);
    int resp = gtk_dialog_run(GTK_DIALOG(dlg));
    gtk_widget_destroy(dlg);
    return resp == GTK_RESPONSE_ACCEPT;
}

int sgui_check_output(SigilUi *ui, const char *path, const char *what,
                      char *err, size_t err_n) {
    if (!path || !*path) {
        if (err && err_n) g_snprintf(err, err_n, "Choose an output file for %s.", what);
        return -1;
    }
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        if (err && err_n) g_snprintf(err, err_n, "Output path is a directory: %s", path);
        return -1;
    }
    if (!sgui_confirm_overwrite(ui, path)) {
        if (err && err_n) g_snprintf(err, err_n, "Cancelled: output file already exists.");
        return -1;
    }
    return 0;
}

static void out_reset(SgUiOut *out) {
    out->tmp_path = NULL;
    out->target_path = NULL;
    out->fd = -1;
}

int sgui_out_open(SgUiOut *out, const char *target, mode_t mode, char *err,
                  size_t err_n) {
    out_reset(out);
    if (!target || !*target) {
        if (err && err_n) g_strlcpy(err, "missing output path", err_n);
        return -1;
    }
    size_t need = strlen(target) + sizeof(".tmp.XXXXXX");
    char *tmpl = malloc(need);
    if (!tmpl) {
        if (err && err_n) g_strlcpy(err, "out of memory", err_n);
        return -1;
    }
    int wr = g_snprintf(tmpl, (gulong)need, "%s.tmp.XXXXXX", target);
    if (wr < 0 || (size_t)wr >= need) {
        free(tmpl);
        if (err && err_n) g_strlcpy(err, "output path is too long", err_n);
        return -1;
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot create output temp: %s", strerror(errno));
        free(tmpl);
        return -1;
    }
    if (fchmod(fd, mode) != 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot set output permissions: %s", strerror(errno));
        close(fd);
        unlink(tmpl);
        free(tmpl);
        return -1;
    }
    char *target_copy = strdup(target);
    if (!target_copy) {
        close(fd);
        unlink(tmpl);
        free(tmpl);
        if (err && err_n) g_strlcpy(err, "out of memory", err_n);
        return -1;
    }
    out->fd = fd;
    out->tmp_path = tmpl;
    out->target_path = target_copy;
    return 0;
}

void sgui_out_abort(SgUiOut *out) {
    if (!out) return;
    if (out->fd >= 0) close(out->fd);
    if (out->tmp_path) {
        unlink(out->tmp_path);
        free(out->tmp_path);
    }
    free(out->target_path);
    out_reset(out);
}

int sgui_out_commit(SgUiOut *out, char *err, size_t err_n) {
    if (!out || out->fd < 0 || !out->tmp_path || !out->target_path) {
        if (err && err_n) g_strlcpy(err, "no output file is open", err_n);
        return -1;
    }
    int fd = out->fd;
    out->fd = -1;
    if (fsync(fd) != 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot flush output: %s", strerror(errno));
        close(fd);
        unlink(out->tmp_path);
        free(out->tmp_path);
        free(out->target_path);
        out_reset(out);
        return -1;
    }
    if (close(fd) != 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot close output: %s", strerror(errno));
        unlink(out->tmp_path);
        free(out->tmp_path);
        free(out->target_path);
        out_reset(out);
        return -1;
    }
    if (rename(out->tmp_path, out->target_path) != 0) {
        if (err && err_n) g_snprintf(err, err_n, "cannot replace output file: %s", strerror(errno));
        unlink(out->tmp_path);
        free(out->tmp_path);
        free(out->target_path);
        out_reset(out);
        return -1;
    }
    free(out->tmp_path);
    free(out->target_path);
    out_reset(out);
    return 0;
}

/* ---------- animated cyber backdrop --------------------------------------- */

static double bg_hash(unsigned int n) {
    double x = sin((double)n * 12.9898 + 78.233) * 43758.5453;
    return x - floor(x);
}

/* Fixed constellation nodes: static mesh skeleton with animated pulses. */
static void bg_node_pos(int i, int w, int h, double *x, double *y) {
    double u = bg_hash((unsigned int)i * 3u + 1u);
    double v = bg_hash((unsigned int)i * 3u + 2u);
    *x = (double)w * (0.10 + 0.80 * u);
    *y = (double)h * (0.08 + 0.58 * v);
}

static const int BG_EDGES[][2] = {
    {0, 4}, {0, 7}, {0, 12}, {1, 5}, {1, 8}, {2, 6}, {2, 9}, {2, 14},
    {3, 7}, {3, 10}, {3, 15}, {4, 9}, {4, 16}, {5, 10}, {5, 13}, {6, 11},
    {6, 18}, {7, 12}, {8, 13}, {8, 17}, {9, 14}, {10, 15}, {11, 15},
    {12, 16}, {13, 17}, {14, 18}, {15, 19}, {16, 18}, {17, 19}
};

static const char SGUI_GLYPHS[] = "01ATLAS{}[]<>/\\|=+*#:;.$";

static void glyph_imgs_free(SigilUi *ui) {
    for (int i = 0; i < SGUI_GLYPH_COUNT; i++) {
        if (ui->glyph_img[i]) cairo_surface_destroy(ui->glyph_img[i]);
        ui->glyph_img[i] = NULL;
    }
    ui->glyph_w = 0;
    ui->glyph_h = 0;
    ui->glyph_baseline = 0;
}

/* Rasterise each rain glyph once into a tiny white-on-transparent mask so the
 * animation blits masks instead of shaping and rasterising text every frame. */
static gboolean glyph_imgs_get(SigilUi *ui) {
    if (ui->glyph_w > 0) return TRUE;
    cairo_surface_t *tmp = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 8, 8);
    if (cairo_surface_status(tmp) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(tmp);
        return FALSE;
    }
    cairo_t *cr = cairo_create(tmp);
    cairo_select_font_face(cr, "DejaVu Sans Mono", CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 12.0);
    cairo_font_extents_t fe;
    cairo_font_extents(cr, &fe);
    double max_adv = 0.0;
    for (int i = 0; i < SGUI_GLYPH_COUNT; i++) {
        cairo_text_extents_t te;
        char text[2] = { SGUI_GLYPHS[i], '\0' };
        cairo_text_extents(cr, text, &te);
        if (te.x_advance > max_adv) max_adv = te.x_advance;
    }
    cairo_destroy(cr);
    cairo_surface_destroy(tmp);
    int cw = (int)ceil(max_adv) + 1;
    int ch = (int)ceil(fe.ascent + fe.descent) + 1;
    int baseline = (int)ceil(fe.ascent) + 1;
    if (cw < 4) cw = 4;
    if (ch < 4) ch = 4;
    for (int i = 0; i < SGUI_GLYPH_COUNT; i++) {
        cairo_surface_t *g = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, cw, ch);
        if (cairo_surface_status(g) != CAIRO_STATUS_SUCCESS) {
            cairo_surface_destroy(g);
            glyph_imgs_free(ui);
            return FALSE;
        }
        cairo_t *gcr = cairo_create(g);
        cairo_select_font_face(gcr, "DejaVu Sans Mono", CAIRO_FONT_SLANT_NORMAL,
                               CAIRO_FONT_WEIGHT_BOLD);
        cairo_set_font_size(gcr, 12.0);
        cairo_set_source_rgba(gcr, 1.0, 1.0, 1.0, 1.0);
        char text[2] = { SGUI_GLYPHS[i], '\0' };
        cairo_move_to(gcr, 0.0, (double)baseline);
        cairo_show_text(gcr, text);
        cairo_destroy(gcr);
        ui->glyph_img[i] = g;
    }
    ui->glyph_w = cw;
    ui->glyph_h = ch;
    ui->glyph_baseline = baseline;
    return TRUE;
}

/* Pre-rendered soft cyan dot used for constellation pulses. */
static cairo_surface_t *glow_sprite_get(SigilUi *ui) {
    if (ui->glow_sprite) return ui->glow_sprite;
    cairo_surface_t *s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 16, 16);
    if (cairo_surface_status(s) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(s);
        return NULL;
    }
    cairo_t *cr = cairo_create(s);
    cairo_pattern_t *p = cairo_pattern_create_radial(8.0, 8.0, 0.0, 8.0, 8.0, 8.0);
    cairo_pattern_add_color_stop_rgba(p, 0.0, 0.75, 0.98, 1.0, 0.70);
    cairo_pattern_add_color_stop_rgba(p, 0.35, 0.21, 0.80, 1.0, 0.30);
    cairo_pattern_add_color_stop_rgba(p, 1.0, 0.21, 0.80, 1.0, 0.0);
    cairo_set_source(cr, p);
    cairo_paint(cr);
    cairo_pattern_destroy(p);
    cairo_destroy(cr);
    ui->glow_sprite = s;
    return s;
}

/* Pre-rendered tiny filled dots for node cores, ring glints and the core.
 * Colour is baked; size variants keep the twinkle smooth without drawing arcs
 * every frame. */
typedef struct {
    cairo_surface_t *surf;
} BgDot;

static cairo_surface_t *dot_sprite_make(double r, double cr, double cg, double cb, double a) {
    int size = (int)ceil(r * 2.0) + 4;
    if (size < 4) size = 4;
    if ((size & 1) == 0) size++;
    double c = (double)(size - 1) / 2.0;
    cairo_surface_t *s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, size, size);
    if (cairo_surface_status(s) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(s);
        return NULL;
    }
    cairo_t *cr2 = cairo_create(s);
    cairo_set_source_rgba(cr2, cr, cg, cb, a);
    cairo_arc(cr2, c + 0.5, c + 0.5, r, 0.0, 2.0 * SG_PI);
    cairo_fill(cr2);
    cairo_destroy(cr2);
    return s;
}

static void draw_dot(cairo_t *cr, cairo_surface_t *s, double x, double y) {
    if (!s) return;
    int sw = cairo_image_surface_get_width(s);
    int sh = cairo_image_surface_get_height(s);
    cairo_set_source_surface(cr, s, floor(x + 0.5) - (double)(sw / 2),
                             floor(y + 0.5) - (double)(sh / 2));
    cairo_paint(cr);
}

static double bg_edge_t(int e, double phase) {
    return fmod(phase * 0.22 + (double)e * 0.173, 1.0);
}

static void bg_glint_pos(int r, int j, double phase, double cx, double cy,
                         double *x, double *y) {
    double radius = 52.0 + 28.0 * (double)r;
    double dir = (r % 2) ? -1.0 : 1.0;
    double speed = 0.35 + 0.12 * (double)r;
    double a = phase * dir * speed * (j ? 0.55 : 1.0) +
               (double)r * 1.05 + (double)j * SG_PI;
    *x = cx + cos(a) * radius;
    *y = cy + sin(a) * radius;
}

static void bg_pulse_pos(int k, double pulse, double cx, double cy,
                         double *x, double *y) {
    double grow = 1.0 - pulse;
    double a = (double)k * (2.0 * SG_PI / 8.0) + 0.4 + grow * 0.7;
    double rad = 14.0 + 52.0 * grow;
    *x = cx + cos(a) * rad;
    *y = cy + sin(a) * rad;
}

static double bg_core_radius(double phase) {
    return 6.0 + 2.0 * sin(phase * 1.4);
}

static double bg_sweep_y(double phase, double H) {
    return fmod(phase * 42.0, H + 180.0) - 90.0;
}

/* Each glyph-rain column is rendered once into a tall ARGB strip (8 glyphs,
 * faded and tinted) and then just blitted at its moving head position.  The
 * strip is rebuilt only when the character epoch or integer x offset changes,
 * which happens a few times per second instead of shaping every glyph on every
 * frame. */
static void glyph_cols_free(SigilUi *ui) {
    for (int c = 0; c < SGUI_BG_COLS; c++) {
        if (ui->glyph_col[c]) cairo_surface_destroy(ui->glyph_col[c]);
        ui->glyph_col[c] = NULL;
        ui->glyph_col_px[c] = -1000000;
        ui->glyph_col_epoch[c] = -1;
    }
    ui->glyph_col_w = 0;
    ui->glyph_col_h = 0;
    ui->glyph_col_screen_w = 0;
}

static gboolean glyph_cols_get(SigilUi *ui, double phase, int w) {
    if (!glyph_imgs_get(ui)) return FALSE;
    int strip_h = (SGUI_BG_ROWS - 1) * SGUI_BG_GLYPH_STEP + ui->glyph_h;
    if (ui->glyph_col_w != ui->glyph_w || ui->glyph_col_h != strip_h ||
        ui->glyph_col_screen_w != w) {
        glyph_cols_free(ui);
        for (int c = 0; c < SGUI_BG_COLS; c++) {
            cairo_surface_t *s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32,
                                                            ui->glyph_w, strip_h);
            if (cairo_surface_status(s) != CAIRO_STATUS_SUCCESS) {
                cairo_surface_destroy(s);
                glyph_cols_free(ui);
                return FALSE;
            }
            ui->glyph_col[c] = s;
        }
        ui->glyph_col_w = ui->glyph_w;
        ui->glyph_col_h = strip_h;
        ui->glyph_col_screen_w = w;
    }
    int epoch = (int)floor(phase * 1.5);
    for (int c = 0; c < SGUI_BG_COLS; c++) {
        double x = ((double)w / (double)SGUI_BG_COLS) * ((double)c + 0.5) +
                   sin(phase * 0.2 + (double)c) * 3.0;
        int px = (int)floor(x + 0.5) - 1;
        if (ui->glyph_col_epoch[c] == epoch && ui->glyph_col_px[c] == px) continue;
        cairo_surface_t *s = ui->glyph_col[c];
        cairo_t *ccr = cairo_create(s);
        cairo_set_operator(ccr, CAIRO_OPERATOR_CLEAR);
        cairo_paint(ccr);
        cairo_set_operator(ccr, CAIRO_OPERATOR_OVER);
        for (int row = 0; row < SGUI_BG_ROWS; row++) {
            unsigned int seed = (unsigned int)c * 97u + (unsigned int)row * 31u +
                                (unsigned int)epoch;
            size_t gi = (size_t)(bg_hash(seed) * (double)SGUI_GLYPH_COUNT) % SGUI_GLYPH_COUNT;
            double alpha = (1.0 - (double)row / (double)SGUI_BG_ROWS) *
                           (0.07 + 0.14 * bg_hash((unsigned int)c * 13u + 11u));
            if (row == 0) alpha += 0.20;
            cairo_set_source_rgba(ccr, 0.32 + 0.25 * bg_hash(seed + 5u),
                                  0.92, 0.96, alpha);
            cairo_mask_surface(ccr, ui->glyph_img[gi], 0.0,
                               (double)((SGUI_BG_ROWS - 1 - row) * SGUI_BG_GLYPH_STEP));
        }
        cairo_destroy(ccr);
        cairo_surface_flush(s);
        ui->glyph_col_epoch[c] = epoch;
        ui->glyph_col_px[c] = px;
    }
    return TRUE;
}

/* Full static scene (gradient, glows, vignette, perspective grid, fixed
 * constellation skeleton and holographic rings), rendered once per size into
 * a client-side image surface.  Everything that never moves lives here so a
 * frame update only has to repaint tiny dirty rectangles over it. */
static cairo_surface_t *render_backdrop_base(int w, int h) {
    double W = (double)w, H = (double)h;
    cairo_surface_t *surface = cairo_image_surface_create(CAIRO_FORMAT_RGB24, w, h);
    if (cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(surface);
        return NULL;
    }
    cairo_t *cr = cairo_create(surface);

    cairo_pattern_t *bg = cairo_pattern_create_linear(0, 0, W, H);
    cairo_pattern_add_color_stop_rgb(bg, 0.0, 0.016, 0.027, 0.051);
    cairo_pattern_add_color_stop_rgb(bg, 0.55, 0.027, 0.063, 0.098);
    cairo_pattern_add_color_stop_rgb(bg, 1.0, 0.020, 0.035, 0.075);
    cairo_set_source(cr, bg);
    cairo_paint(cr);
    cairo_pattern_destroy(bg);

    cairo_pattern_t *glow = cairo_pattern_create_radial(W * 0.82, H * 0.12, 0.0,
                                                        W * 0.82, H * 0.12, W * 0.62);
    cairo_pattern_add_color_stop_rgba(glow, 0.0, 0.21, 0.88, 1.0, 0.12);
    cairo_pattern_add_color_stop_rgba(glow, 1.0, 0.0, 0.0, 0.0, 0.0);
    cairo_set_source(cr, glow);
    cairo_paint(cr);
    cairo_pattern_destroy(glow);
    glow = cairo_pattern_create_radial(W * 0.10, H * 0.92, 0.0,
                                       W * 0.10, H * 0.92, W * 0.55);
    cairo_pattern_add_color_stop_rgba(glow, 0.0, 0.76, 0.42, 1.0, 0.09);
    cairo_pattern_add_color_stop_rgba(glow, 1.0, 0.0, 0.0, 0.0, 0.0);
    cairo_set_source(cr, glow);
    cairo_paint(cr);
    cairo_pattern_destroy(glow);

    cairo_pattern_t *vig = cairo_pattern_create_radial(W * 0.5, H * 0.45, H * 0.15,
                                                       W * 0.5, H * 0.45, W * 0.80);
    cairo_pattern_add_color_stop_rgba(vig, 0.0, 0.0, 0.0, 0.0, 0.0);
    cairo_pattern_add_color_stop_rgba(vig, 1.0, 0.0, 0.0, 0.0, 0.42);
    cairo_set_source(cr, vig);
    cairo_paint(cr);
    cairo_pattern_destroy(vig);

    /* Digital floor: perspective grid converging on the vanishing point. */
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_FAST);
    double horizon = H * 0.70;
    double vx = W * 0.5;
    cairo_set_line_width(cr, 1.0);
    for (int i = 0; i < 12; i++) {
        double f = (double)i / 12.0;
        double yy = horizon + (H - horizon) * f * f;
        double a = 0.035 + 0.10 * f;
        cairo_set_source_rgba(cr, 0.21, 0.78, 0.98, a);
        cairo_move_to(cr, 0.0, yy);
        cairo_line_to(cr, W, yy);
        cairo_stroke(cr);
    }
    for (int k = -11; k <= 11; k++) {
        double bottom_x = W * 0.5 + (double)k * (W / 10.5);
        double top_x = vx + (double)k * 7.0;
        cairo_set_source_rgba(cr, 0.20, 0.68, 0.95, 0.055);
        cairo_move_to(cr, top_x, horizon);
        cairo_line_to(cr, bottom_x, H);
        cairo_stroke(cr);
    }
    cairo_set_source_rgba(cr, 0.21, 0.88, 1.0, 0.16);
    cairo_set_line_width(cr, 1.2);
    cairo_move_to(cr, 0.0, horizon);
    cairo_line_to(cr, W, horizon);
    cairo_stroke(cr);

    /* Constellation skeleton: fixed nodes and edges, animated pulses overlay. */
    double nx[SGUI_BG_NODES], ny[SGUI_BG_NODES];
    for (int i = 0; i < SGUI_BG_NODES; i++) bg_node_pos(i, w, h, &nx[i], &ny[i]);
    const int n_edges = (int)(sizeof(BG_EDGES) / sizeof(BG_EDGES[0]));
    cairo_set_line_width(cr, 1.0);
    for (int e = 0; e < n_edges; e++) {
        int a = BG_EDGES[e][0];
        int b = BG_EDGES[e][1];
        cairo_set_source_rgba(cr, 0.24, 0.78, 0.98, 0.11);
        cairo_move_to(cr, nx[a], ny[a]);
        cairo_line_to(cr, nx[b], ny[b]);
        cairo_stroke(cr);
    }

    /* Holographic rings around the virtual core (static arcs; glints orbit). */
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_DEFAULT);
    double cx = W * 0.86, cy = H * 0.20;
    for (int r = 0; r < 3; r++) {
        double radius = 52.0 + (double)r * 28.0;
        double a0 = (double)r * 1.05 + 0.35;
        double span = 1.1 + 0.5 * (double)r;
        cairo_set_line_width(cr, r == 0 ? 1.8 : 1.1);
        cairo_set_source_rgba(cr, r == 1 ? 0.76 : 0.25, r == 1 ? 0.45 : 0.88,
                              0.98, 0.15 - 0.025 * (double)r);
        cairo_arc(cr, cx, cy, radius, a0, a0 + span);
        cairo_stroke(cr);
        cairo_arc(cr, cx, cy, radius, a0 + SG_PI, a0 + SG_PI + span * 0.7);
        cairo_stroke(cr);
    }
    cairo_set_source_rgba(cr, 0.35, 0.92, 1.0, 0.11);
    cairo_arc(cr, cx, cy, 130.0, 0.0, 2.0 * SG_PI);
    cairo_stroke(cr);
    for (int i = 0; i < SGUI_BG_NODES; i++) {
        cairo_set_source_rgba(cr, 0.21, 0.88, 1.0, 0.14);
        cairo_arc(cr, nx[i], ny[i], 6.5, 0.0, 2.0 * SG_PI);
        cairo_stroke(cr);
    }

    cairo_destroy(cr);
    return surface;
}

/* Draw only the animated foreground of the backdrop: falling glyph rain,
 * travelling constellation pulses, node twinkles, ring glints, core pulse,
 * scan sweep and action sparks.  Static geometry is already in bg_base. */
/* Process-lifetime cache of tiny pre-rendered dots (a few hundred bytes). */
static cairo_surface_t *g_node_dot[4];
static cairo_surface_t *g_glint_dot[2][2]; /* [purple?][small?] */
static cairo_surface_t *g_core_halo[5];    /* radius 4..8 */
static cairo_surface_t *g_core_dot[3];     /* radius 1.3, 1.7, 2.1 */
static gboolean g_dots_ready;

static void bg_dots_init(void) {
    if (g_dots_ready) return;
    g_dots_ready = TRUE;
    for (int q = 0; q < 4; q++)
        g_node_dot[q] = dot_sprite_make(1.6 + 0.4 * (double)q, 0.72, 0.96, 1.0, 0.72);
    g_glint_dot[0][0] = dot_sprite_make(2.4, 0.76, 0.45, 1.0, 0.82);
    g_glint_dot[0][1] = dot_sprite_make(1.5, 0.76, 0.45, 1.0, 0.30);
    g_glint_dot[1][0] = dot_sprite_make(2.4, 0.35, 0.92, 1.0, 0.82);
    g_glint_dot[1][1] = dot_sprite_make(1.5, 0.35, 0.92, 1.0, 0.30);
    for (int q = 0; q < 5; q++)
        g_core_halo[q] = dot_sprite_make(4.0 + (double)q, 0.76, 0.45, 1.0, 0.12);
    for (int q = 0; q < 3; q++)
        g_core_dot[q] = dot_sprite_make(1.3 + 0.4 * (double)q, 0.65, 0.97, 1.0, 0.65);
}

/* Draw only the animated foreground of the backdrop: falling glyph rain,
 * travelling constellation pulses, node twinkles, ring glints, core pulse,
 * scan sweep and action sparks.  Static geometry is already in bg_base.
 * Every moving element is a pre-rendered blit or tiny dot sprite, so the
 * function can draw unclipped over the restored dirty rectangles. */
static void draw_backdrop_dynamic(SigilUi *ui, cairo_t *cr, int w, int h,
                                  double phase, double pulse) {
    double W = (double)w, H = (double)h;

    /* Falling glyph rain: one cached strip blit per column. */
    if (glyph_cols_get(ui, phase, w)) {
        double span = H + 190.0;
        for (int c = 0; c < SGUI_BG_COLS; c++) {
            double speed = 26.0 + (double)(c % 5) * 11.0;
            double head = fmod(phase * speed +
                               bg_hash((unsigned int)c * 7u + 3u) * span, span) - 95.0;
            double y_top = floor(head + 0.5) - (double)ui->glyph_baseline -
                           (double)((SGUI_BG_ROWS - 1) * SGUI_BG_GLYPH_STEP);
            cairo_set_source_surface(cr, ui->glyph_col[c],
                                     (double)ui->glyph_col_px[c], y_top);
            cairo_paint(cr);
        }
    } else {
        /* Rare allocation-failure fallback: draw masks directly. */
        double span = H + 190.0;
        for (int c = 0; c < SGUI_BG_COLS; c++) {
            double speed = 26.0 + (double)(c % 5) * 11.0;
            double head = fmod(phase * speed +
                               bg_hash((unsigned int)c * 7u + 3u) * span, span) - 95.0;
            double x = (W / (double)SGUI_BG_COLS) * ((double)c + 0.5) +
                       sin(phase * 0.2 + (double)c) * 3.0;
            for (int row = 0; row < SGUI_BG_ROWS; row++) {
                double yy = head - (double)row * SGUI_BG_GLYPH_STEP;
                if (yy < -12.0 || yy > H + 12.0) continue;
                unsigned int seed = (unsigned int)c * 97u + (unsigned int)row * 31u +
                                    (unsigned int)(phase * 1.5);
                size_t gi = (size_t)(bg_hash(seed) * (double)SGUI_GLYPH_COUNT) %
                            SGUI_GLYPH_COUNT;
                double alpha = (1.0 - (double)row / (double)SGUI_BG_ROWS) *
                               (0.07 + 0.14 * bg_hash((unsigned int)c * 13u + 11u));
                if (row == 0) alpha += 0.20;
                cairo_set_source_rgba(cr, 0.32 + 0.25 * bg_hash(seed + 5u),
                                      0.92, 0.96, alpha);
                if (ui->glyph_w > 0) {
                    cairo_mask_surface(cr, ui->glyph_img[gi],
                                       floor(x + 0.5) - 1.0,
                                       floor(yy + 0.5) - (double)ui->glyph_baseline);
                }
            }
        }
    }

    /* Travelling light pulses along the constellation edges. */
    double nx[SGUI_BG_NODES], ny[SGUI_BG_NODES];
    for (int i = 0; i < SGUI_BG_NODES; i++) bg_node_pos(i, w, h, &nx[i], &ny[i]);
    cairo_surface_t *sprite = glow_sprite_get(ui);
    const int n_edges = (int)(sizeof(BG_EDGES) / sizeof(BG_EDGES[0]));
    for (int e = 0; e < n_edges; e++) {
        int a = BG_EDGES[e][0];
        int b = BG_EDGES[e][1];
        double t = bg_edge_t(e, phase);
        double px = nx[a] + (nx[b] - nx[a]) * t;
        double py = ny[a] + (ny[b] - ny[a]) * t;
        if (sprite) {
            cairo_set_source_surface(cr, sprite, floor(px + 0.5) - 8.0,
                                     floor(py + 0.5) - 8.0);
            cairo_paint(cr);
        } else {
            cairo_set_source_rgba(cr, 0.55, 0.95, 1.0, 0.5);
            cairo_arc(cr, px, py, 2.5, 0.0, 2.0 * SG_PI);
            cairo_fill(cr);
        }
    }

    /* Node cores twinkle; halos are part of the static scene. */
    bg_dots_init();
    for (int i = 0; i < SGUI_BG_NODES; i++) {
        double r = 1.6 + 1.2 * (0.5 + 0.5 * sin(phase * 0.9 + (double)i * 0.7));
        int q = (int)floor((r - 1.6) / 0.4 + 0.5);
        if (q < 0) q = 0;
        if (q > 3) q = 3;
        if (g_node_dot[q]) {
            draw_dot(cr, g_node_dot[q], nx[i], ny[i]);
        } else {
            cairo_set_source_rgba(cr, 0.72, 0.96, 1.0, 0.72);
            cairo_arc(cr, nx[i], ny[i], r, 0.0, 2.0 * SG_PI);
            cairo_fill(cr);
        }
    }

    /* Orbiting glints on the holographic rings and pulsing core. */
    double cx = W * 0.86, cy = H * 0.20;
    for (int r = 0; r < 3; r++) {
        for (int j = 0; j < 2; j++) {
            double gx, gy;
            bg_glint_pos(r, j, phase, cx, cy, &gx, &gy);
            cairo_surface_t *dot = g_glint_dot[r == 1 ? 0 : 1][j];
            if (dot) {
                draw_dot(cr, dot, gx, gy);
            } else {
                double gr = j ? 1.5 : 2.4;
                if (r == 1) cairo_set_source_rgba(cr, 0.76, 0.45, 1.0, j ? 0.30 : 0.82);
                else cairo_set_source_rgba(cr, 0.35, 0.92, 1.0, j ? 0.30 : 0.82);
                cairo_arc(cr, gx, gy, gr, 0.0, 2.0 * SG_PI);
                cairo_fill(cr);
            }
        }
    }
    int hq = (int)floor(bg_core_radius(phase) - 4.0 + 0.5);
    if (hq < 0) hq = 0;
    if (hq > 4) hq = 4;
    if (g_core_halo[hq]) {
        draw_dot(cr, g_core_halo[hq], cx, cy);
    } else {
        cairo_set_source_rgba(cr, 0.76, 0.45, 1.0, 0.12);
        cairo_arc(cr, cx, cy, bg_core_radius(phase), 0.0, 2.0 * SG_PI);
        cairo_fill(cr);
    }
    double core_dot_r = 1.7 + 0.4 * sin(phase * 1.4);
    int cq = (int)floor((core_dot_r - 1.3) / 0.4 + 0.5);
    if (cq < 0) cq = 0;
    if (cq > 2) cq = 2;
    if (g_core_dot[cq]) {
        draw_dot(cr, g_core_dot[cq], cx, cy);
    } else {
        cairo_set_source_rgba(cr, 0.65, 0.97, 1.0, 0.65);
        cairo_arc(cr, cx, cy, core_dot_r, 0.0, 2.0 * SG_PI);
        cairo_fill(cr);
    }

    /* Thin vertical scan sweep: crisp line with a narrow soft band. */
    double sweep_y = bg_sweep_y(phase, H);
    cairo_pattern_t *sweep = cairo_pattern_create_linear(0.0, sweep_y - 3.0, 0.0,
                                                         sweep_y + 3.0);
    cairo_pattern_add_color_stop_rgba(sweep, 0.0, 0.24, 0.88, 1.0, 0.0);
    cairo_pattern_add_color_stop_rgba(sweep, 0.5, 0.24, 0.88, 1.0, 0.065);
    cairo_pattern_add_color_stop_rgba(sweep, 1.0, 0.24, 0.88, 1.0, 0.0);
    cairo_set_source(cr, sweep);
    cairo_rectangle(cr, 0.0, sweep_y - 3.0, W, 6.0);
    cairo_fill(cr);
    cairo_pattern_destroy(sweep);
    cairo_set_source_rgba(cr, 0.55, 0.95, 1.0, 0.16);
    cairo_set_line_width(cr, 1.0);
    cairo_move_to(cr, 0.0, sweep_y);
    cairo_line_to(cr, W, sweep_y);
    cairo_stroke(cr);

    /* Action pulse: eight soft sparks radiating from the core. */
    if (pulse > 0.01) {
        for (int k = 0; k < 8; k++) {
            double px, py;
            bg_pulse_pos(k, pulse, cx, cy, &px, &py);
            if (sprite) {
                cairo_set_source_surface(cr, sprite, floor(px + 0.5) - 8.0,
                                         floor(py + 0.5) - 8.0);
                cairo_paint_with_alpha(cr, 0.25 + 0.65 * pulse);
            } else {
                cairo_set_source_rgba(cr, 0.6, 0.95, 1.0, 0.6 * pulse);
                cairo_arc(cr, px, py, 2.2, 0.0, 2.0 * SG_PI);
                cairo_fill(cr);
            }
        }
    }
}

typedef struct { int x, y, w, h; } BgDirtyRect;
typedef struct { BgDirtyRect r[SGUI_BG_MAX_DIRTY]; int n; } BgDirty;

static void bg_dirty_add(BgDirty *d, double x0, double y0,
                         double x1, double y1, int w, int h) {
    if (d->n >= SGUI_BG_MAX_DIRTY) return;
    int ix0 = (int)floor(x0), iy0 = (int)floor(y0);
    int ix1 = (int)ceil(x1), iy1 = (int)ceil(y1);
    if (ix0 < 0) ix0 = 0;
    if (iy0 < 0) iy0 = 0;
    if (ix1 > w) ix1 = w;
    if (iy1 > h) iy1 = h;
    if (ix1 <= ix0 || iy1 <= iy0) return;
    BgDirtyRect *r = &d->r[d->n++];
    r->x = ix0; r->y = iy0; r->w = ix1 - ix0; r->h = iy1 - iy0;
}

/* Collect the old and new bounds of every animated element as a flat list of
 * rectangles.  The frame compositor restores bg_base with plain row copies
 * over these rectangles and then draws every element unclipped, so no complex
 * Cairo clip region is ever built. */
static void backdrop_collect_dirty(SigilUi *ui, BgDirty *d, int w, int h,
                                   double old_phase, double old_pulse,
                                   double new_phase, double new_pulse) {
    double W = (double)w, H = (double)h;
    double phases[2] = { old_phase, new_phase };
    d->n = 0;
    if (ui->glyph_w > 0) {
        int gw = ui->glyph_col_w > 0 ? ui->glyph_col_w : ui->glyph_w;
        int gh = ui->glyph_col_h > 0 ? ui->glyph_col_h
                                     : (SGUI_BG_ROWS - 1) * SGUI_BG_GLYPH_STEP + ui->glyph_h;
        int baseline = ui->glyph_baseline;
        double span = H + 190.0;
        for (int c = 0; c < SGUI_BG_COLS; c++) {
            double speed = 26.0 + (double)(c % 5) * 11.0;
            for (int p = 0; p < 2; p++) {
                double phase = phases[p];
                double head = fmod(phase * speed +
                                   bg_hash((unsigned int)c * 7u + 3u) * span, span) - 95.0;
                double x = (W / (double)SGUI_BG_COLS) * ((double)c + 0.5) +
                           sin(phase * 0.2 + (double)c) * 3.0;
                int px = (int)floor(x + 0.5) - 1;
                double y_top = floor(head + 0.5) - (double)baseline -
                               (double)((SGUI_BG_ROWS - 1) * SGUI_BG_GLYPH_STEP);
                bg_dirty_add(d, (double)px, y_top, (double)(px + gw), y_top + (double)gh, w, h);
            }
        }
    }
    double nx[SGUI_BG_NODES], ny[SGUI_BG_NODES];
    for (int i = 0; i < SGUI_BG_NODES; i++) {
        bg_node_pos(i, w, h, &nx[i], &ny[i]);
        bg_dirty_add(d, nx[i] - 6.0, ny[i] - 6.0, nx[i] + 6.0, ny[i] + 6.0, w, h);
    }
    const int n_edges = (int)(sizeof(BG_EDGES) / sizeof(BG_EDGES[0]));
    for (int e = 0; e < n_edges; e++) {
        int a = BG_EDGES[e][0];
        int b = BG_EDGES[e][1];
        for (int p = 0; p < 2; p++) {
            double t = bg_edge_t(e, phases[p]);
            double px = nx[a] + (nx[b] - nx[a]) * t;
            double py = ny[a] + (ny[b] - ny[a]) * t;
            bg_dirty_add(d, px - 10.0, py - 10.0, px + 10.0, py + 10.0, w, h);
        }
    }
    double cx = W * 0.86, cy = H * 0.20;
    for (int r = 0; r < 3; r++) {
        for (int j = 0; j < 2; j++) {
            for (int p = 0; p < 2; p++) {
                double gx, gy;
                bg_glint_pos(r, j, phases[p], cx, cy, &gx, &gy);
                bg_dirty_add(d, gx - 5.0, gy - 5.0, gx + 5.0, gy + 5.0, w, h);
            }
        }
    }
    bg_dirty_add(d, cx - 12.0, cy - 12.0, cx + 12.0, cy + 12.0, w, h);
    for (int p = 0; p < 2; p++) {
        double sy = bg_sweep_y(phases[p], H);
        bg_dirty_add(d, 0.0, sy - 4.0, W, sy + 4.0, w, h);
    }
    if (old_pulse > 0.01 || new_pulse > 0.01) {
        for (int k = 0; k < 8; k++) {
            if (old_pulse > 0.01) {
                double px, py;
                bg_pulse_pos(k, old_pulse, cx, cy, &px, &py);
                bg_dirty_add(d, px - 10.0, py - 10.0, px + 10.0, py + 10.0, w, h);
            }
            if (new_pulse > 0.01) {
                double px, py;
                bg_pulse_pos(k, new_pulse, cx, cy, &px, &py);
                bg_dirty_add(d, px - 10.0, py - 10.0, px + 10.0, py + 10.0, w, h);
            }
        }
    }
}

/* Restore bg_base into bg_frame for the dirty rectangles.  Both surfaces are
 * RGB24 at the same size, so a row copy per rectangle is far faster than a
 * clipped Cairo paint with dozens of rectangles. */
static void bg_restore_dirty(SigilUi *ui, const BgDirty *d) {
    cairo_surface_flush(ui->bg_frame);
    cairo_surface_flush(ui->bg_base);
    unsigned char *fd = cairo_image_surface_get_data(ui->bg_frame);
    const unsigned char *bd = cairo_image_surface_get_data(ui->bg_base);
    if (!fd || !bd) return;
    int fstride = cairo_image_surface_get_stride(ui->bg_frame);
    int bstride = cairo_image_surface_get_stride(ui->bg_base);
    for (int i = 0; i < d->n; i++) {
        const BgDirtyRect *r = &d->r[i];
        size_t rowbytes = (size_t)r->w * 4u;
        for (int y = r->y; y < r->y + r->h; y++) {
            memcpy(fd + (size_t)y * (size_t)fstride + (size_t)r->x * 4u,
                   bd + (size_t)y * (size_t)bstride + (size_t)r->x * 4u,
                   rowbytes);
        }
    }
    cairo_surface_mark_dirty(ui->bg_frame);
}

/* Merge all old/new damage rectangles in one call; incremental
 * cairo_region_union_rectangle() over 130+ rects is O(n^2) and was one of the
 * most expensive parts of a tick. */
static cairo_region_t *bg_dirty_region(const BgDirty *d) {
    if (!d || d->n <= 0) return cairo_region_create();
    cairo_rectangle_int_t rects[SGUI_BG_MAX_DIRTY];
    int n = d->n < SGUI_BG_MAX_DIRTY ? d->n : SGUI_BG_MAX_DIRTY;
    for (int i = 0; i < n; i++) {
        rects[i].x = d->r[i].x;
        rects[i].y = d->r[i].y;
        rects[i].width = d->r[i].w;
        rects[i].height = d->r[i].h;
    }
    return cairo_region_create_rectangles(rects, n);
}

/* Restore bg_base into bg_frame for the already-merged dirty region. */
static void bg_restore_region(SigilUi *ui, cairo_region_t *reg) {
    if (!ui || !reg) return;
    cairo_surface_flush(ui->bg_frame);
    cairo_surface_flush(ui->bg_base);
    unsigned char *fd = cairo_image_surface_get_data(ui->bg_frame);
    const unsigned char *bd = cairo_image_surface_get_data(ui->bg_base);
    if (!fd || !bd) return;
    int fstride = cairo_image_surface_get_stride(ui->bg_frame);
    int bstride = cairo_image_surface_get_stride(ui->bg_base);
    int n = cairo_region_num_rectangles(reg);
    for (int i = 0; i < n; i++) {
        cairo_rectangle_int_t r;
        cairo_region_get_rectangle(reg, i, &r);
        size_t rowbytes = (size_t)r.width * 4u;
        for (int y = r.y; y < r.y + r.height; y++) {
            memcpy(fd + (size_t)y * (size_t)fstride + (size_t)r.x * 4u,
                   bd + (size_t)y * (size_t)bstride + (size_t)r.x * 4u,
                   rowbytes);
        }
    }
    cairo_surface_mark_dirty(ui->bg_frame);
}

/* Ensure the static base and frame surfaces exist at the widget size. */
static gboolean backdrop_prepare(SigilUi *ui, int w, int h) {
    if (!ui->bg_base || ui->bg_base_w != w || ui->bg_base_h != h) {
        if (ui->bg_base) cairo_surface_destroy(ui->bg_base);
        ui->bg_base = render_backdrop_base(w, h);
        ui->bg_base_w = w;
        ui->bg_base_h = h;
        if (ui->bg_frame) {
            cairo_surface_destroy(ui->bg_frame);
            ui->bg_frame = NULL;
            ui->bg_frame_w = ui->bg_frame_h = 0;
        }
    }
    if (!ui->bg_base) return FALSE;
    if (!ui->bg_frame || ui->bg_frame_w != w || ui->bg_frame_h != h) {
        if (ui->bg_frame) cairo_surface_destroy(ui->bg_frame);
        ui->bg_frame = cairo_image_surface_create(CAIRO_FORMAT_RGB24, w, h);
        if (cairo_surface_status(ui->bg_frame) != CAIRO_STATUS_SUCCESS) {
            cairo_surface_destroy(ui->bg_frame);
            ui->bg_frame = NULL;
            ui->bg_frame_w = ui->bg_frame_h = 0;
            return FALSE;
        }
        ui->bg_frame_w = w;
        ui->bg_frame_h = h;
    }
    return TRUE;
}

static void backdrop_render_full(SigilUi *ui, int w, int h) {
    if (!backdrop_prepare(ui, w, h)) return;
    cairo_t *fcr = cairo_create(ui->bg_frame);
    cairo_set_operator(fcr, CAIRO_OPERATOR_SOURCE);
    cairo_set_source_surface(fcr, ui->bg_base, 0, 0);
    cairo_paint(fcr);
    cairo_set_operator(fcr, CAIRO_OPERATOR_OVER);
    draw_backdrop_dynamic(ui, fcr, w, h, ui->phase, ui->pulse);
    cairo_destroy(fcr);
    cairo_surface_flush(ui->bg_frame);
    ui->bg_phase = ui->phase;
    ui->bg_pulse = ui->pulse;
}

/* Add the fully opaque interior of a rounded rectangle to a Cairo region.
 * Corners are stepped in a few horizontal slices; nothing outside the painted
 * shape is ever treated as an occluder. */
static void occ_add_rounded(cairo_region_t *reg, int x, int y, int w, int h, int r) {
    if (!reg || w <= 0 || h <= 0) return;
    if (r <= 0 || w < 2 * r + 2 || h < 2 * r + 2) {
        cairo_rectangle_int_t rect = { x, y, w, h };
        cairo_region_union_rectangle(reg, &rect);
        return;
    }
    cairo_rectangle_int_t mid = { x, y + r, w, h - 2 * r };
    cairo_region_union_rectangle(reg, &mid);
    for (int pass = 0; pass < 2; pass++) {
        int i = 0;
        while (i < r) {
            double dy = (double)r - ((double)i + 0.5);
            double root = sqrt((double)r * (double)r - dy * dy);
            int inset = r - (int)floor(root);
            if (inset < 0) inset = 0;
            int j = i + 1;
            while (j < r) {
                double dy2 = (double)r - ((double)j + 0.5);
                double root2 = sqrt((double)r * (double)r - dy2 * dy2);
                int inset2 = r - (int)floor(root2);
                if (inset2 != inset) break;
                j++;
            }
            int yy = pass == 0 ? y + i : y + h - j;
            cairo_rectangle_int_t strip = { x + inset, yy, w - 2 * inset, j - i };
            if (strip.width > 0) cairo_region_union_rectangle(reg, &strip);
            i = j;
        }
    }
}

typedef struct {
    SigilUi *ui;
    cairo_region_t *reg;
    int w, h;
} OccCtx;

static void occ_collect(GtkWidget *widget, gpointer data) {
    OccCtx *ctx = (OccCtx *)data;
    if (!widget || !ctx || !ctx->ui) return;
    if (!gtk_widget_get_mapped(widget)) return;
    gpointer mark = g_object_get_data(G_OBJECT(widget), "sgui-occ-radius");
    if (mark) {
        int r = GPOINTER_TO_INT(mark) - 1;
        int wx = 0, wy = 0;
        if (!gtk_widget_translate_coordinates(widget, ctx->ui->backdrop, 0, 0, &wx, &wy))
            return;
        GtkAllocation al;
        gtk_widget_get_allocation(widget, &al);
        int x0 = wx, y0 = wy, x1 = wx + al.width, y1 = wy + al.height;
        /* Clip to every ancestor between the panel and the backdrop so a
         * scrolled-off card can never occlude unrelated pixels. */
        for (GtkWidget *a = gtk_widget_get_parent(widget);
             a && a != ctx->ui->backdrop; a = gtk_widget_get_parent(a)) {
            GtkAllocation aa;
            gtk_widget_get_allocation(a, &aa);
            int ax = 0, ay = 0;
            if (!gtk_widget_translate_coordinates(a, ctx->ui->backdrop, 0, 0, &ax, &ay))
                break;
            if (ax > x0) x0 = ax;
            if (ay > y0) y0 = ay;
            if (ax + aa.width < x1) x1 = ax + aa.width;
            if (ay + aa.height < y1) y1 = ay + aa.height;
        }
        if (x0 < 0) x0 = 0;
        if (y0 < 0) y0 = 0;
        if (x1 > ctx->w) x1 = ctx->w;
        if (y1 > ctx->h) y1 = ctx->h;
        if (x1 > x0 && y1 > y0)
            occ_add_rounded(ctx->reg, x0, y0, x1 - x0, y1 - y0, r);
        return; /* opaque panel: children add nothing */
    }
    if (GTK_IS_CONTAINER(widget)) {
        GList *children = gtk_container_get_children(GTK_CONTAINER(widget));
        for (GList *l = children; l; l = l->next)
            occ_collect(GTK_WIDGET(l->data), ctx);
        g_list_free(children);
    }
}

/* Build the region of the shell that is completely opaque and therefore does
 * not need backdrop repaints underneath it. */
static cairo_region_t *occ_build_region(SigilUi *ui, int w, int h) {
    if (!ui || !ui->shell || !ui->backdrop) return NULL;
    cairo_region_t *reg = cairo_region_create();
    if (!reg) return NULL;
    OccCtx ctx = { ui, reg, w, h };
    occ_collect(ui->shell, &ctx);
    return reg;
}

/* The opaque-panel geometry only changes on resize, page switch or a layout
 * reflow.  Walking the widget tree every frame just to rediscover the same
 * rectangles wasted time, so cache it and refresh periodically as a safety
 * net (and every frame while the stack slide transition is running). */
static cairo_region_t *occ_cached(SigilUi *ui, int w, int h, gboolean force) {
    if (!ui) return NULL;
    gboolean stale = !ui->occ_region || ui->occ_w != w || ui->occ_h != h ||
                     ui->occ_dirty || ui->occ_ttl == 0 || force;
    if (stale) {
        cairo_region_t *fresh = occ_build_region(ui, w, h);
        if (!fresh) return ui->occ_region;
        if (ui->occ_region) cairo_region_destroy(ui->occ_region);
        ui->occ_region = fresh;
        ui->occ_w = w;
        ui->occ_h = h;
        ui->occ_dirty = FALSE;
        ui->occ_ttl = 20;
    } else if (ui->occ_ttl > 0) {
        ui->occ_ttl--;
    }
    return ui->occ_region;
}

/* Incrementally update only the old/new bounds of each moving element in
 * bg_frame, then ask GTK to repaint just those rectangles on the widget. */
static void backdrop_tick(SigilUi *ui) {
    if (!ui || !ui->backdrop || !gtk_widget_get_mapped(ui->backdrop)) return;
    int w = gtk_widget_get_allocated_width(ui->backdrop);
    int h = gtk_widget_get_allocated_height(ui->backdrop);
    if (w <= 1 || h <= 1) return;
    if (!ui->bg_frame || ui->bg_frame_w != w || ui->bg_frame_h != h ||
        !ui->bg_base || ui->bg_base_w != w || ui->bg_base_h != h ||
        ui->bg_force_full) {
        gtk_widget_queue_draw(ui->backdrop);
        return;
    }
    if (ui->bg_phase == ui->phase && ui->bg_pulse == ui->pulse) return;

    BgDirty dirty;
    backdrop_collect_dirty(ui, &dirty, w, h, ui->bg_phase, ui->bg_pulse,
                           ui->phase, ui->pulse);
    if (dirty.n == 0) {
        ui->bg_phase = ui->phase;
        ui->bg_pulse = ui->pulse;
        return;
    }
    cairo_region_t *reg = bg_dirty_region(&dirty);
    if (reg) bg_restore_region(ui, reg);
    else bg_restore_dirty(ui, &dirty);

    cairo_t *fcr = cairo_create(ui->bg_frame);
    draw_backdrop_dynamic(ui, fcr, w, h, ui->phase, ui->pulse);
    cairo_destroy(fcr);
    cairo_surface_flush(ui->bg_frame);
    ui->bg_phase = ui->phase;
    ui->bg_pulse = ui->pulse;

    if (reg) {
        /* Repaint only backdrop pixels that are actually visible: anything
         * under an opaque shell panel needs no GTK redraw at all. */
        gboolean sliding = ui->stack &&
            gtk_stack_get_transition_running(GTK_STACK(ui->stack));
        cairo_region_t *occ = occ_cached(ui, w, h, sliding);
        if (occ) cairo_region_subtract(reg, occ);
        if (!cairo_region_is_empty(reg))
            gtk_widget_queue_draw_region(ui->backdrop, reg);
        cairo_region_destroy(reg);
    } else {
        gtk_widget_queue_draw(ui->backdrop);
    }
}

static gboolean on_backdrop_draw(GtkWidget *widget, cairo_t *cr, gpointer data) {
    SigilUi *ui = (SigilUi *)data;
    int w = gtk_widget_get_allocated_width(widget);
    int h = gtk_widget_get_allocated_height(widget);
    if (!ui || w <= 0 || h <= 0) return TRUE;
    if (ui->bg_force_full || !ui->bg_frame ||
        ui->bg_frame_w != w || ui->bg_frame_h != h) {
        backdrop_render_full(ui, w, h);
        ui->bg_force_full = FALSE;
    }
    if (ui->bg_frame) {
        cairo_set_source_surface(cr, ui->bg_frame, 0, 0);
        cairo_paint(cr);
    } else {
        cairo_set_source_rgb(cr, 0.016, 0.027, 0.051);
        cairo_paint(cr);
    }
    return TRUE;
}

static gboolean on_logo_draw(GtkWidget *widget, cairo_t *cr, gpointer data) {
    SigilUi *ui = (SigilUi *)data;
    int w = gtk_widget_get_allocated_width(widget);
    int h = gtk_widget_get_allocated_height(widget);
    double phase = ui ? ui->phase : 0.0;
    double cx = (double)w / 2.0, cy = (double)h / 2.0;
    double radius = (double)(w < h ? w : h) * 0.34;
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    for (int layer = 0; layer < 2; layer++) {
        double rot = phase * (layer == 0 ? 0.35 : -0.26) + (layer == 0 ? 0.0 : 0.5);
        double r = radius - (double)layer * 4.5;
        cairo_set_line_width(cr, layer == 0 ? 1.8 : 1.2);
        if (layer == 0) cairo_set_source_rgba(cr, 0.21, 0.88, 1.0, 0.95);
        else cairo_set_source_rgba(cr, 0.76, 0.45, 1.0, 0.85);
        for (int i = 0; i < 6; i++) {
            double a = rot + (double)i * SG_PI / 3.0;
            double x = cx + cos(a) * r;
            double y = cy + sin(a) * r;
            if (i == 0) cairo_move_to(cr, x, y);
            else cairo_line_to(cr, x, y);
        }
        cairo_close_path(cr);
        cairo_stroke(cr);
    }
    double orbit = radius + 4.0;
    cairo_set_line_width(cr, 1.0);
    cairo_set_source_rgba(cr, 0.40, 0.92, 1.0, 0.22);
    cairo_arc(cr, cx, cy, orbit, 0.0, 2.0 * SG_PI);
    cairo_stroke(cr);
    double oa = phase * 0.9;
    cairo_set_source_rgba(cr, 0.85, 0.99, 1.0, 0.95);
    cairo_arc(cr, cx + cos(oa) * orbit, cy + sin(oa) * orbit, 2.0, 0.0, 2.0 * SG_PI);
    cairo_fill(cr);
    /* Central sigil: a keyhole/diamond hybrid. */
    cairo_set_source_rgba(cr, 0.36, 0.95, 1.0, 0.95);
    cairo_move_to(cr, cx, cy - radius * 0.52);
    cairo_line_to(cr, cx + radius * 0.42, cy);
    cairo_line_to(cr, cx, cy + radius * 0.52);
    cairo_line_to(cr, cx - radius * 0.42, cy);
    cairo_close_path(cr);
    cairo_set_line_width(cr, 1.6);
    cairo_stroke(cr);
    cairo_arc(cr, cx, cy - 1.5, radius * 0.16, 0.0, 2.0 * SG_PI);
    cairo_fill(cr);
    return TRUE;
}

static gboolean on_anim_tick(gpointer data) {
    SigilUi *ui = (SigilUi *)data;
    if (!ui || !ui->window) return G_SOURCE_REMOVE;
    gint64 now = g_get_monotonic_time();
    if (ui->last_tick_us != 0 && now - ui->last_tick_us < 30000) {
        return G_SOURCE_CONTINUE;
    }
    double dt = 0.0;
    if (ui->last_tick_us != 0) dt = (double)(now - ui->last_tick_us) / 1000000.0;
    if (dt <= 0.0 || dt > 0.5) dt = (double)SGUI_TICK_MS / 1000.0;
    ui->last_tick_us = now;
    ui->phase += dt; /* one phase unit per second, independent of tick rate */
    if (ui->phase > 100000.0) ui->phase = fmod(ui->phase, 3600.0);
    if (ui->pulse > 0.002) ui->pulse *= pow(0.90, dt / 0.05);
    else ui->pulse = 0.0;
    backdrop_tick(ui);
    if (ui->logo && gtk_widget_get_mapped(ui->logo)) {
        gtk_widget_queue_draw(ui->logo);
    }
    return G_SOURCE_CONTINUE;
}

static void on_window_destroy(GtkWidget *widget, gpointer data) {
    (void)widget;
    SigilUi *ui = (SigilUi *)data;
    if (ui->tick_id != 0) {
        g_source_remove(ui->tick_id);
        ui->tick_id = 0;
    }
    glyph_cols_free(ui);
    glyph_imgs_free(ui);
    if (ui->bg_base) cairo_surface_destroy(ui->bg_base);
    if (ui->bg_frame) cairo_surface_destroy(ui->bg_frame);
    if (ui->glow_sprite) cairo_surface_destroy(ui->glow_sprite);
    if (ui->occ_region) cairo_region_destroy(ui->occ_region);
    ui->occ_region = NULL;
    ui->bg_base = NULL;
    ui->bg_frame = NULL;
    ui->glow_sprite = NULL;
    ui->bg_phase = 0.0;
    ui->bg_pulse = 0.0;
    ui->backdrop = NULL;
    ui->logo = NULL;
    ui->window = NULL;
    g_free(ui);
}

/* ---------- legacy v0.1 seed + Encrypt/Decrypt flow ----------------------- */

static int seed_from_ui(SigilUi *ui, const uint8_t **seed_out, size_t *len_out) {
    const char *text = gtk_entry_get_text(GTK_ENTRY(ui->seed_entry));
    size_t len = strlen(text);
    int ok = (len >= SIGIL_SEED_MIN && len <= SIGIL_SEED_MAX &&
              sigil_seed_valid((const uint8_t *)text, len));
    if (seed_out) *seed_out = (const uint8_t *)text;
    if (len_out) *len_out = len;
    return ok ? 0 : -1;
}

static void update_seed_state(SigilUi *ui) {
    const char *text = gtk_entry_get_text(GTK_ENTRY(ui->seed_entry));
    size_t len = strlen(text);
    char msg[160];
    int ok = (len >= SIGIL_SEED_MIN && len <= SIGIL_SEED_MAX &&
              sigil_seed_valid((const uint8_t *)text, len));
    GtkStyleContext *ctx = gtk_widget_get_style_context(ui->seed_status);
    gtk_style_context_remove_class(ctx, "seed-ok");
    gtk_style_context_remove_class(ctx, "seed-bad");
    if (ok) {
        snprintf(msg, sizeof msg, "Seed ready (%zu/32 characters).", len);
        gtk_style_context_add_class(ctx, "seed-ok");
    } else if (len == 0) {
        snprintf(msg, sizeof msg, "Enter 8-32 characters, or press Random.");
        gtk_style_context_add_class(ctx, "seed-bad");
    } else if (len < SIGIL_SEED_MIN) {
        snprintf(msg, sizeof msg, "Too short: %zu of 8 minimum characters.", len);
        gtk_style_context_add_class(ctx, "seed-bad");
    } else if (len > SIGIL_SEED_MAX) {
        snprintf(msg, sizeof msg, "Too long: %zu of 32 maximum characters.", len);
        gtk_style_context_add_class(ctx, "seed-bad");
    } else {
        snprintf(msg, sizeof msg, "Use only the 84 allowed seed characters.");
        gtk_style_context_add_class(ctx, "seed-bad");
    }
    gtk_label_set_text(GTK_LABEL(ui->seed_status), msg);
    gtk_widget_set_sensitive(ui->btn_encrypt, ok);
    gtk_widget_set_sensitive(ui->btn_decrypt, ok);
}

static void on_seed_changed(GtkEditable *editable, gpointer data) {
    (void)editable;
    update_seed_state((SigilUi *)data);
}

static void on_seed_show_toggled(GtkToggleButton *btn, gpointer data) {
    SigilUi *ui = (SigilUi *)data;
    gboolean active = gtk_toggle_button_get_active(btn);
    gtk_entry_set_visibility(GTK_ENTRY(ui->seed_entry), active);
    gtk_button_set_label(GTK_BUTTON(btn), active ? "Hide" : "Show");
}

static void on_copy_seed(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    const char *text = gtk_entry_get_text(GTK_ENTRY(ui->seed_entry));
    if (!*text) {
        sgui_set_status(ui, "No seed to copy yet.", -1);
        return;
    }
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, -1);
    sgui_set_status(ui, "Seed copied to clipboard. Keep it private.", 0);
}

static void on_random_seed(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    uint8_t seed[SIGIL_SEED_MAX];
    if (sigil_random_seed(seed, SIGIL_SEED_GENERATED) != 0) {
        sgui_set_status(ui, "Could not read the OS random source.", -1);
        return;
    }
    char s[SIGIL_SEED_GENERATED + 1];
    memcpy(s, seed, SIGIL_SEED_GENERATED);
    s[SIGIL_SEED_GENERATED] = 0;
    sigil_wipe(seed, sizeof seed);
    gtk_entry_set_text(GTK_ENTRY(ui->seed_entry), s);
    sigil_wipe(s, sizeof s);
    char msg[180];
    snprintf(msg, sizeof msg,
             "Fresh %u-character seed generated. Save it: without it the message cannot be decrypted.",
             (unsigned)SIGIL_SEED_GENERATED);
    sgui_set_status(ui, msg, 0);
}

static void on_copy_enc(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    size_t len = 0;
    char *text = sgui_view_get_text(ui->enc_output, &len);
    if (len == 0) {
        sgui_set_status(ui, "Nothing to copy yet.", -1);
        g_free(text);
        return;
    }
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, (gint)len);
    sgui_set_status(ui, "Ciphertext copied to clipboard.", 1);
    g_free(text);
}

static void on_copy_dec(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    size_t len = 0;
    char *text = sgui_view_get_text(ui->dec_output, &len);
    if (len == 0) {
        sgui_set_status(ui, "Nothing to copy yet.", -1);
        g_free(text);
        return;
    }
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, (gint)len);
    sgui_set_status(ui, ui->dec_is_hex ? "Hex view copied to clipboard."
                                       : "Plaintext copied to clipboard.", 1);
    g_free(text);
}

static void set_counts(SigilUi *ui) {
    size_t enc_len = 0, dec_len = 0;
    char *t = sgui_view_get_text(ui->enc_input, &enc_len);
    g_free(t);
    char buf[64];
    snprintf(buf, sizeof buf, "%zu bytes in", enc_len);
    gtk_label_set_text(GTK_LABEL(ui->enc_count), buf);

    t = sgui_view_get_text(ui->dec_input, &dec_len);
    g_free(t);
    snprintf(buf, sizeof buf, "%zu chars in", dec_len);
    gtk_label_set_text(GTK_LABEL(ui->dec_count), buf);
}

static void on_encrypt(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    const uint8_t *seed = NULL;
    size_t seed_len = 0;
    if (seed_from_ui(ui, &seed, &seed_len) != 0) {
        sgui_set_status(ui, "Seed is not valid.", -1);
        return;
    }
    size_t in_len = 0;
    char *in = sgui_view_get_text(ui->enc_input, &in_len);
    char *ct = NULL;
    size_t ct_len = 0;
    if (sigil_message_encrypt(seed, seed_len, (const uint8_t *)in, in_len,
                              &ct, &ct_len) != 0) {
        sgui_set_status(ui, "Encryption failed. Check the seed and try again.", -1);
        g_free(in);
        return;
    }
    sgui_view_set_text(ui->enc_output, ct, ct_len);
    char msg[180];
    snprintf(msg, sizeof msg,
             "Encrypted %zu byte%s into %zu characters. Seed stays secret; ciphertext is safe to share.",
             in_len, in_len == 1 ? "" : "s", ct_len);
    sgui_set_status(ui, msg, 1);
    gtk_widget_set_sensitive(ui->btn_copy_enc, TRUE);
    gtk_widget_set_sensitive(ui->btn_send_dec, TRUE);
    g_free(in);
    free(ct);
}

static void on_decrypt(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    const uint8_t *seed = NULL;
    size_t seed_len = 0;
    if (seed_from_ui(ui, &seed, &seed_len) != 0) {
        sgui_set_status(ui, "Seed is not valid.", -1);
        return;
    }
    size_t in_len = 0;
    char *in = sgui_view_get_text(ui->dec_input, &in_len);
    uint8_t *pt = NULL;
    size_t pt_len = 0;
    if (sigil_message_decrypt(seed, seed_len, in, in_len, &pt, &pt_len) != 0) {
        sgui_view_set_text(ui->dec_output, "", 0);
        ui->dec_is_hex = 0;
        sgui_set_status(ui, "Decryption failed: wrong seed, or the ciphertext was changed or truncated.", -1);
        gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec), "Copy plaintext");
        gtk_widget_set_sensitive(ui->btn_copy_dec, FALSE);
        g_free(in);
        return;
    }
    gboolean is_hex = FALSE;
    char *disp = sgui_display_bytes(pt, pt_len, &is_hex);
    ui->dec_is_hex = is_hex ? 1 : 0;
    gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec),
                         is_hex ? "Copy hex" : "Copy plaintext");
    sgui_view_set_text(ui->dec_output, disp, strlen(disp));
    char msg[180];
    if (is_hex) {
        snprintf(msg, sizeof msg, "Decrypted %zu bytes of binary plaintext (shown as hex).", pt_len);
    } else {
        snprintf(msg, sizeof msg, "Decrypted successfully: %zu byte%s.", pt_len,
                 pt_len == 1 ? "" : "s");
    }
    sgui_set_status(ui, msg, 1);
    gtk_widget_set_sensitive(ui->btn_copy_dec, TRUE);
    g_free(disp);
    g_free(in);
    free(pt);
}

static void on_clear_enc(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    sgui_view_set_text(ui->enc_input, "", 0);
    sgui_view_set_text(ui->enc_output, "", 0);
    gtk_widget_set_sensitive(ui->btn_copy_enc, FALSE);
    gtk_widget_set_sensitive(ui->btn_send_dec, FALSE);
    set_counts(ui);
    sgui_set_status(ui, "Encrypt tab cleared.", 0);
}

static void on_clear_dec(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    sgui_view_set_text(ui->dec_input, "", 0);
    sgui_view_set_text(ui->dec_output, "", 0);
    ui->dec_is_hex = 0;
    gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec), "Copy plaintext");
    gtk_widget_set_sensitive(ui->btn_copy_dec, FALSE);
    set_counts(ui);
    sgui_set_status(ui, "Decrypt tab cleared.", 0);
}

static void on_send_to_decrypt(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    size_t len = 0;
    char *text = sgui_view_get_text(ui->enc_output, &len);
    if (len == 0) {
        sgui_set_status(ui, "Encrypt something first.", -1);
        g_free(text);
        return;
    }
    sgui_view_set_text(ui->dec_input, text, len);
    g_free(text);
    sgui_view_set_text(ui->dec_output, "", 0);
    ui->dec_is_hex = 0;
    gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec), "Copy plaintext");
    gtk_widget_set_sensitive(ui->btn_copy_dec, FALSE);
    gtk_notebook_set_current_page(GTK_NOTEBOOK(ui->notebook), 1);
    set_counts(ui);
    sgui_set_status(ui, "Ciphertext moved to the Decrypt tab.", 0);
}

static void on_buffer_changed(GtkTextBuffer *buf, gpointer data) {
    (void)buf;
    set_counts((SigilUi *)data);
}

static gboolean on_key_press(GtkWidget *widget, GdkEventKey *event, gpointer data) {
    (void)widget;
    SigilUi *ui = (SigilUi *)data;
    if ((event->state & GDK_CONTROL_MASK) && event->keyval == GDK_KEY_Return) {
        GtkWidget *legacy = g_object_get_data(G_OBJECT(ui->window), "legacy-page");
        if (!ui->stack || !legacy ||
            gtk_stack_get_visible_child(GTK_STACK(ui->stack)) != legacy) {
            return FALSE;
        }
        int page = gtk_notebook_get_current_page(GTK_NOTEBOOK(ui->notebook));
        if (page == 0) on_encrypt(NULL, ui);
        else on_decrypt(NULL, ui);
        return TRUE;
    }
    return FALSE;
}

static void on_seed_activate(GtkEntry *entry, gpointer data) {
    (void)entry;
    SigilUi *ui = (SigilUi *)data;
    int page = gtk_notebook_get_current_page(GTK_NOTEBOOK(ui->notebook));
    if (page == 0) on_encrypt(NULL, ui);
    else on_decrypt(NULL, ui);
}

static GtkWidget *make_section_label(const char *text) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(l), "section-title");
    return l;
}

static GtkWidget *make_dim_label(const char *text) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 1.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(l), "dim");
    return l;
}

static GtkWidget *build_tab(gboolean enc,
                            GtkWidget **input_out, GtkWidget **output_out,
                            GtkWidget **count_out, GtkWidget **action_out,
                            GtkWidget **clear_out, GtkWidget **copy_out,
                            GtkWidget **send_out) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(page, 12);
    gtk_widget_set_margin_start(page, 2);
    gtk_widget_set_margin_end(page, 2);

    GtkWidget *in_head = sgui_row_new(8);
    GtkWidget *in_title = make_section_label(enc ? "Plaintext" : "Ciphertext");
    GtkWidget *count = make_dim_label("");
    gtk_box_pack_start(GTK_BOX(in_head), in_title, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(in_head), count, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), in_head, FALSE, FALSE, 0);

    GtkWidget *in_view = sgui_make_text_view(TRUE);
    GtkWidget *in_scroll = sgui_scrolled(in_view, 130);
    gtk_box_pack_start(GTK_BOX(page), in_scroll, TRUE, TRUE, 0);

    GtkWidget *actions = sgui_row_new(8);
    GtkWidget *action = sgui_button_new(enc ? "Encrypt" : "Decrypt", "primary");
    GtkWidget *clear = sgui_button_new("Clear", NULL);
    gtk_box_pack_start(GTK_BOX(actions), action, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(actions), clear, FALSE, FALSE, 0);

    GtkWidget *copy = sgui_button_new(enc ? "Copy ciphertext" : "Copy plaintext", NULL);
    gtk_box_pack_end(GTK_BOX(actions), copy, FALSE, FALSE, 0);
    if (enc) {
        GtkWidget *send = sgui_button_new("Send to Decrypt", NULL);
        gtk_box_pack_end(GTK_BOX(actions), send, FALSE, FALSE, 0);
        gtk_widget_set_sensitive(send, FALSE);
        if (send_out) *send_out = send;
    }
    gtk_box_pack_start(GTK_BOX(page), actions, FALSE, FALSE, 0);

    GtkWidget *out_head = sgui_row_new(8);
    GtkWidget *out_title = make_section_label(enc ? "Ciphertext (A-Z a-z 0-9 pairs)" : "Plaintext");
    gtk_box_pack_start(GTK_BOX(out_head), out_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), out_head, FALSE, FALSE, 0);

    GtkWidget *out_view = sgui_make_text_view(FALSE);
    GtkWidget *out_scroll = sgui_scrolled(out_view, 130);
    gtk_box_pack_start(GTK_BOX(page), out_scroll, TRUE, TRUE, 0);

    *input_out = in_view;
    *output_out = out_view;
    *count_out = count;
    *action_out = action;
    *clear_out = clear;
    *copy_out = copy;
    gtk_widget_set_sensitive(copy, FALSE);
    return page;
}

static GtkWidget *build_legacy_page(SigilUi *ui) {
    GtkWidget *scroll = sgui_page_new(
        "01 · LEGACY", "Encrypt & Decrypt",
        "The original v0.1 text envelope: pair-encoded ciphertext from an 8-32 character seed. WARNING: this legacy format is cryptographically broken (32 known plaintext bytes recover its key); use it only for existing legacy messages. Real data belongs on the v2 pages.");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *seed_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_style_context_add_class(gtk_widget_get_style_context(seed_card), "seed-card");
    occ_mark(seed_card, 12);
    gtk_box_pack_start(GTK_BOX(body), seed_card, FALSE, FALSE, 0);

    GtkWidget *seed_head = sgui_row_new(8);
    GtkWidget *seed_title = gtk_label_new("Seed");
    gtk_label_set_xalign(GTK_LABEL(seed_title), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(seed_title), "card-title");
    GtkWidget *seed_note = gtk_label_new("secret · never leave in argv or logs");
    gtk_label_set_xalign(GTK_LABEL(seed_note), 1.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(seed_note), "dim");
    gtk_box_pack_start(GTK_BOX(seed_head), seed_title, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(seed_head), seed_note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card), seed_head, FALSE, FALSE, 0);

    GtkWidget *seed_row = sgui_row_new(8);
    ui->seed_entry = sgui_entry_new("8-32 characters: A-Z a-z 0-9 and specials", TRUE);
    gtk_entry_set_max_length(GTK_ENTRY(ui->seed_entry), (gint)SIGIL_SEED_MAX);
    gtk_box_pack_start(GTK_BOX(seed_row), ui->seed_entry, TRUE, TRUE, 0);

    ui->seed_show = gtk_toggle_button_new_with_label("Show");
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->seed_show), "ghost");
    gtk_box_pack_start(GTK_BOX(seed_row), ui->seed_show, FALSE, FALSE, 0);
    GtkWidget *random_btn = sgui_button_new("Random", NULL);
    gtk_box_pack_start(GTK_BOX(seed_row), random_btn, FALSE, FALSE, 0);
    GtkWidget *copy_seed = sgui_button_new("Copy", NULL);
    gtk_box_pack_start(GTK_BOX(seed_row), copy_seed, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card), seed_row, FALSE, FALSE, 0);

    ui->seed_status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(ui->seed_status), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(ui->seed_status), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(seed_card), ui->seed_status, FALSE, FALSE, 0);

    ui->notebook = gtk_notebook_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->notebook), "sigil-tabs");
    gtk_widget_set_vexpand(ui->notebook, TRUE);
    gtk_box_pack_start(GTK_BOX(body), ui->notebook, TRUE, TRUE, 0);

    GtkWidget *enc_clear = NULL, *enc_copy = NULL, *enc_send = NULL;
    GtkWidget *enc_page = build_tab(TRUE, &ui->enc_input, &ui->enc_output,
                                    &ui->enc_count, &ui->btn_encrypt,
                                    &enc_clear, &enc_copy, &enc_send);
    ui->btn_copy_enc = enc_copy;
    ui->btn_send_dec = enc_send;
    gtk_notebook_append_page(GTK_NOTEBOOK(ui->notebook), enc_page,
                             gtk_label_new("Encrypt"));

    GtkWidget *dec_clear = NULL, *dec_copy = NULL;
    GtkWidget *dec_page = build_tab(FALSE, &ui->dec_input, &ui->dec_output,
                                    &ui->dec_count, &ui->btn_decrypt,
                                    &dec_clear, &dec_copy, NULL);
    ui->btn_copy_dec = dec_copy;
    gtk_notebook_append_page(GTK_NOTEBOOK(ui->notebook), dec_page,
                             gtk_label_new("Decrypt"));

    g_signal_connect(ui->seed_entry, "changed", G_CALLBACK(on_seed_changed), ui);
    g_signal_connect(ui->seed_entry, "activate", G_CALLBACK(on_seed_activate), ui);
    g_signal_connect(ui->seed_show, "toggled", G_CALLBACK(on_seed_show_toggled), ui);
    g_signal_connect(random_btn, "clicked", G_CALLBACK(on_random_seed), ui);
    g_signal_connect(copy_seed, "clicked", G_CALLBACK(on_copy_seed), ui);
    g_signal_connect(ui->btn_encrypt, "clicked", G_CALLBACK(on_encrypt), ui);
    g_signal_connect(ui->btn_decrypt, "clicked", G_CALLBACK(on_decrypt), ui);
    g_signal_connect(ui->btn_copy_enc, "clicked", G_CALLBACK(on_copy_enc), ui);
    g_signal_connect(ui->btn_copy_dec, "clicked", G_CALLBACK(on_copy_dec), ui);
    g_signal_connect(ui->btn_send_dec, "clicked", G_CALLBACK(on_send_to_decrypt), ui);
    g_signal_connect(enc_clear, "clicked", G_CALLBACK(on_clear_enc), ui);
    g_signal_connect(dec_clear, "clicked", G_CALLBACK(on_clear_dec), ui);

    GtkTextBuffer *enc_buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->enc_input));
    GtkTextBuffer *dec_buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->dec_input));
    g_signal_connect(enc_buf, "changed", G_CALLBACK(on_buffer_changed), ui);
    g_signal_connect(dec_buf, "changed", G_CALLBACK(on_buffer_changed), ui);

    return scroll;
}

/* ---------- sidebar shell -------------------------------------------------- */

static void on_nav_clicked(GtkButton *btn, gpointer data) {
    SigilUi *ui = (SigilUi *)data;
    int idx = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(btn), "nav-index"));
    if (idx < 0 || idx >= SGUI_PAGE_COUNT || !ui->stack) return;
    gtk_stack_set_visible_child_name(GTK_STACK(ui->stack), NAV_NAMES[idx]);
}

static void on_visible_child_changed(GObject *stack, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    SigilUi *ui = (SigilUi *)data;
    const char *name = gtk_stack_get_visible_child_name(GTK_STACK(stack));
    if (!name) return;
    ui->occ_dirty = TRUE;
    ui->occ_ttl = 0;
    for (int i = 0; i < SGUI_PAGE_COUNT; i++) {
        if (!ui->nav[i]) continue;
        GtkStyleContext *ctx = gtk_widget_get_style_context(ui->nav[i]);
        if (strcmp(name, NAV_NAMES[i]) == 0) gtk_style_context_add_class(ctx, "active");
        else gtk_style_context_remove_class(ctx, "active");
    }
    sgui_pulse(ui);
}

static void activate(GtkApplication *app, gpointer data) {
    (void)data;
    SigilUi *ui = g_new0(SigilUi, 1);

    ui->window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(ui->window), "ATLAS-Sigil");
    gtk_window_set_default_size(GTK_WINDOW(ui->window), 1180, 820);
    gtk_widget_set_size_request(GTK_WIDGET(ui->window), 900, 620);
    gtk_window_set_icon_name(GTK_WINDOW(ui->window), "atlas-sigil");
    gtk_widget_set_name(ui->window, "sigil-window");
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->window), "sigil-window");
    gtk_window_set_role(GTK_WINDOW(ui->window), "atlas-sigil-gui");

    GtkSettings *settings = gtk_settings_get_default();
    gboolean animations = TRUE;
    if (settings) {
        g_object_set(settings, "gtk-application-prefer-dark-theme", TRUE, NULL);
        g_object_get(settings, "gtk-enable-animations", &animations, NULL);
    }
    ui->animate = animations;
    const char *static_env = getenv("ATLAS_SIGIL_STATIC");
    if (static_env && *static_env && strcmp(static_env, "0") != 0) ui->animate = FALSE;

    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_data(provider, APP_CSS, -1, NULL);
    gtk_style_context_add_provider_for_screen(
        gdk_screen_get_default(), GTK_STYLE_PROVIDER(provider),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);

    /* Custom header: animated Cairo sigil logo, title block and live pill. */
    GtkWidget *header = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(header), TRUE);
    gtk_header_bar_set_title(GTK_HEADER_BAR(header), "ATLAS-Sigil");
    gtk_style_context_add_class(gtk_widget_get_style_context(header), "sigil-header");

    GtkWidget *title_box = sgui_row_new(10);
    ui->logo = gtk_drawing_area_new();
    gtk_widget_set_size_request(ui->logo, 34, 34);
    gtk_widget_set_valign(ui->logo, GTK_ALIGN_CENTER);
    g_signal_connect(ui->logo, "draw", G_CALLBACK(on_logo_draw), ui);
    gtk_box_pack_start(GTK_BOX(title_box), ui->logo, FALSE, FALSE, 0);

    GtkWidget *title_text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_valign(title_text, GTK_ALIGN_CENTER);
    GtkWidget *title_main = gtk_label_new("ATLAS-SIGIL");
    gtk_label_set_xalign(GTK_LABEL(title_main), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(title_main), "sigil-header-title");
    GtkWidget *title_sub = gtk_label_new("SIGIL CONSTELLATION · LOCAL NODE");
    gtk_label_set_xalign(GTK_LABEL(title_sub), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(title_sub), "sigil-header-sub");
    gtk_box_pack_start(GTK_BOX(title_text), title_main, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(title_text), title_sub, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(title_box), title_text, FALSE, FALSE, 0);
    gtk_header_bar_set_custom_title(GTK_HEADER_BAR(header), title_box);

    GtkWidget *pill = gtk_label_new("LIVE · NOT AUDITED");
    gtk_widget_set_valign(pill, GTK_ALIGN_CENTER);
    gtk_style_context_add_class(gtk_widget_get_style_context(pill), "sigil-pill");
    gtk_header_bar_pack_end(GTK_HEADER_BAR(header), pill);
    gtk_window_set_titlebar(GTK_WINDOW(ui->window), header);

    /* Overlay: animated backdrop underneath, transparent shell above. */
    GtkWidget *overlay = gtk_overlay_new();
    ui->backdrop = gtk_drawing_area_new();
    gtk_widget_set_hexpand(ui->backdrop, TRUE);
    gtk_widget_set_vexpand(ui->backdrop, TRUE);
    g_signal_connect(ui->backdrop, "draw", G_CALLBACK(on_backdrop_draw), ui);
    gtk_container_add(GTK_CONTAINER(overlay), ui->backdrop);
    gtk_container_add(GTK_CONTAINER(ui->window), overlay);

    GtkWidget *shell = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    ui->shell = shell;
    gtk_style_context_add_class(gtk_widget_get_style_context(shell), "shell");
    gtk_widget_set_hexpand(shell, TRUE);
    gtk_widget_set_vexpand(shell, TRUE);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), shell);

    GtkWidget *sidebar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_style_context_add_class(gtk_widget_get_style_context(sidebar), "sidebar");
    occ_mark(sidebar, 0);
    gtk_widget_set_size_request(sidebar, 228, -1);
    gtk_box_pack_start(GTK_BOX(shell), sidebar, FALSE, FALSE, 0);

    GtkWidget *brand_eb = gtk_label_new("ATLAS NODE");
    gtk_label_set_xalign(GTK_LABEL(brand_eb), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(brand_eb), "brand-eyebrow");
    GtkWidget *brand_title = gtk_label_new("SIGIL");
    gtk_label_set_xalign(GTK_LABEL(brand_title), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(brand_title), "brand-title");
    GtkWidget *brand_sub = gtk_label_new("hybrid crypto workspace · v2");
    gtk_label_set_xalign(GTK_LABEL(brand_sub), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(brand_sub), "brand-sub");
    gtk_box_pack_start(GTK_BOX(sidebar), brand_eb, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(sidebar), brand_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(sidebar), brand_sub, FALSE, FALSE, 0);

    GtkWidget *nav_section = gtk_label_new("WORKSPACE");
    gtk_label_set_xalign(GTK_LABEL(nav_section), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(nav_section), "nav-section");
    gtk_box_pack_start(GTK_BOX(sidebar), nav_section, FALSE, FALSE, 0);

    for (int i = 0; i < SGUI_PAGE_COUNT; i++) {
        GtkWidget *btn = gtk_button_new_with_label(NAV_LABELS[i]);
        gtk_style_context_add_class(gtk_widget_get_style_context(btn), "sigil-nav");
        gtk_widget_set_halign(btn, GTK_ALIGN_FILL);
        g_object_set_data(G_OBJECT(btn), "nav-index", GINT_TO_POINTER(i));
        g_signal_connect(btn, "clicked", G_CALLBACK(on_nav_clicked), ui);
        gtk_box_pack_start(GTK_BOX(sidebar), btn, FALSE, FALSE, 0);
        ui->nav[i] = btn;
    }

    GtkWidget *side_foot = gtk_label_new(
        "Local-only node. No telemetry, no network.\nKeys and passphrases stay in process memory; nothing is written to argv or logs.\nExperimental: not audited, do not protect real secrets yet.");
    gtk_label_set_xalign(GTK_LABEL(side_foot), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(side_foot), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(side_foot), 30);
    gtk_style_context_add_class(gtk_widget_get_style_context(side_foot), "sidebar-foot");
    gtk_box_pack_end(GTK_BOX(sidebar), side_foot, FALSE, FALSE, 0);

    GtkWidget *main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(main_box), "main-area");
    gtk_widget_set_hexpand(main_box, TRUE);
    gtk_widget_set_vexpand(main_box, TRUE);
    gtk_box_pack_start(GTK_BOX(shell), main_box, TRUE, TRUE, 0);

    ui->stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(ui->stack), GTK_STACK_TRANSITION_TYPE_SLIDE_LEFT_RIGHT);
    gtk_stack_set_transition_duration(GTK_STACK(ui->stack), 180);
    gtk_stack_set_homogeneous(GTK_STACK(ui->stack), FALSE);
    gtk_widget_set_hexpand(ui->stack, TRUE);
    gtk_widget_set_vexpand(ui->stack, TRUE);
    gtk_box_pack_start(GTK_BOX(main_box), ui->stack, TRUE, TRUE, 0);

    GtkWidget *legacy_page = build_legacy_page(ui);
    g_object_set_data(G_OBJECT(ui->window), "legacy-page", legacy_page);
    gtk_stack_add_named(GTK_STACK(ui->stack), legacy_page, NAV_NAMES[0]);
    gtk_stack_add_named(GTK_STACK(ui->stack), sgui_build_seal_page(ui), NAV_NAMES[1]);
    gtk_stack_add_named(GTK_STACK(ui->stack), sgui_build_open_page(ui), NAV_NAMES[2]);
    gtk_stack_add_named(GTK_STACK(ui->stack), sgui_build_sign_page(ui), NAV_NAMES[3]);
    gtk_stack_add_named(GTK_STACK(ui->stack), sgui_build_verify_page(ui), NAV_NAMES[4]);
    gtk_stack_add_named(GTK_STACK(ui->stack), sgui_build_keys_page(ui), NAV_NAMES[5]);
    gtk_stack_add_named(GTK_STACK(ui->stack), sgui_build_inspect_page(ui), NAV_NAMES[6]);

    ui->status = gtk_label_new("Ready. Legacy seed flow and v2 hybrid tools are unlocked.");
    gtk_label_set_xalign(GTK_LABEL(ui->status), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(ui->status), PANGO_ELLIPSIZE_END);
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->status), "status-bar");
    occ_mark(ui->status, 10);
    gtk_box_pack_start(GTK_BOX(main_box), ui->status, FALSE, FALSE, 0);

    GtkWidget *warn = gtk_label_new(
        "Prototype only: standards implemented from scratch, unaudited. The legacy cipher is cryptographically broken; v2 keys and passphrases never leave this process.");
    gtk_label_set_xalign(GTK_LABEL(warn), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(warn), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(warn), "warn");
    gtk_box_pack_start(GTK_BOX(main_box), warn, FALSE, FALSE, 0);

    g_signal_connect(ui->stack, "notify::visible-child",
                     G_CALLBACK(on_visible_child_changed), ui);
    g_signal_connect(ui->window, "key-press-event", G_CALLBACK(on_key_press), ui);
    g_signal_connect(ui->window, "destroy", G_CALLBACK(on_window_destroy), ui);

    update_seed_state(ui);
    set_counts(ui);
    gtk_widget_show_all(ui->window);
    gtk_stack_set_visible_child_name(GTK_STACK(ui->stack), NAV_NAMES[0]);
    on_visible_child_changed(G_OBJECT(ui->stack), NULL, ui);
    if (ui->animate) {
        ui->tick_id = g_timeout_add(SGUI_TICK_MS, on_anim_tick, ui);
    }
    gtk_widget_grab_focus(ui->seed_entry);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            printf("atlas-sigil-gui %s\n", SIGIL_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: atlas-sigil-gui\n"
                   "Graphical front end for the ATLAS-Sigil prototype.\n"
                   "Legacy v0.1 Encrypt/Decrypt plus v2 Keygen, Seal, Open, Sign, Verify and Inspect.\n");
            return 0;
        }
    }
    /* GTK3's Wayland backend on wlroots-style compositors (Mango, sway, cage)
     * copies the whole window buffer on every frame because the compositor
     * keeps the previous buffer until the next commit.  The X11 backend only
     * sends damaged regions, and Xwayland is present on those desktops.  Try
     * X11 first when DISPLAY is set, then fall back to Wayland automatically.
     * An explicit GDK_BACKEND from the user or session always wins. */
    const char *disp = getenv("DISPLAY");
    if (disp && *disp && !getenv("GDK_BACKEND"))
        setenv("GDK_BACKEND", "x11,wayland", 1);

    GtkApplication *app = gtk_application_new("org.atlas.Sigil", SIGIL_APP_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
