#include <gtk/gtk.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "engine.h"
#include "message.h"

#ifndef SIGIL_VERSION
#define SIGIL_VERSION "0.3.1"
#endif

#if GLIB_CHECK_VERSION(2, 74, 0)
#define SIGIL_APP_FLAGS G_APPLICATION_DEFAULT_FLAGS
#else
#define SIGIL_APP_FLAGS G_APPLICATION_FLAGS_NONE
#endif

typedef struct {
    GtkWidget *window;
    GtkWidget *seed_entry;
    GtkWidget *seed_show;
    GtkWidget *seed_status;
    GtkWidget *btn_encrypt;
    GtkWidget *btn_decrypt;
    GtkWidget *enc_input;
    GtkWidget *enc_output;
    GtkWidget *dec_input;
    GtkWidget *dec_output;
    GtkWidget *btn_copy_enc;
    GtkWidget *btn_send_dec;
    GtkWidget *btn_copy_dec;
    GtkWidget *enc_count;
    GtkWidget *dec_count;
    GtkWidget *status;
    GtkWidget *notebook;
    int dec_is_hex;
} SigilUi;

static const char *APP_CSS =
    "#sigil-window, window.sigil-window { background-color: #0f131c;"
    "  background-image: none; color: #e8eef8; }\n"
    "headerbar.sigil-header { background-image: none; background-color: #151b28;"
    "  border-bottom: 1px solid #283247; box-shadow: none; min-height: 46px; }\n"
    "headerbar.sigil-header .title { color: #e8eef8; font-weight: 700; }\n"
    "headerbar.sigil-header .subtitle { color: #8fa0bb; font-size: 11px; }\n"
    ".sigil-root { padding: 16px 18px 14px 18px; background-color: #0f131c; }\n"
    ".seed-card { background-color: #151b28; border: 1px solid #283247;"
    "  border-radius: 14px; padding: 12px 14px; }\n"
    ".seed-title { font-weight: 700; font-size: 13px; color: #c9d7ea; }\n"
    ".dim { color: #8fa0bb; font-size: 11px; }\n"
    ".seed-ok { color: #7ee2a8; font-size: 11px; }\n"
    ".seed-bad { color: #ff9aa2; font-size: 11px; }\n"
    "entry.sigil-entry { background-color: #0d121b; background-image: none;"
    "  color: #e8eef8; border: 1px solid #2c3850; border-radius: 9px;"
    "  padding: 8px 10px; box-shadow: none; caret-color: #4fc3ff; }\n"
    "entry.sigil-entry:focus { border-color: #5aa7ff; }\n"
    "button { background-image: none; background-color: #1b2433; color: #dce7f7;"
    "  border: 1px solid #33415c; border-radius: 9px; padding: 7px 13px;"
    "  box-shadow: none; text-shadow: none; }\n"
    "button:hover { background-color: #243149; border-color: #4b6084; }\n"
    "button:active { background-color: #2a3a56; }\n"
    "button:disabled { color: #66758d; background-color: #141b27;"
    "  border-color: #222c3d; }\n"
    "button.primary { background-image: linear-gradient(135deg, #2f8cff, #4fc3ff);"
    "  color: #07111f; border: none; font-weight: 700; padding: 9px 18px; }\n"
    "button.primary:hover { background-image: linear-gradient(135deg, #4b9dff, #6fd0ff); }\n"
    "button.primary:disabled { background-image: none; background-color: #1c3a5a;"
    "  color: #6c88a5; }\n"
    "notebook.sigil-tabs { background-color: transparent; }\n"
    "notebook.sigil-tabs > header { background-color: transparent; border: none; }\n"
    "notebook.sigil-tabs > header tab { background-color: transparent; border: none;"
    "  padding: 9px 18px; color: #8fa0bb; font-weight: 600; }\n"
    "notebook.sigil-tabs > header tab:hover { color: #dce7f7; }\n"
    "notebook.sigil-tabs > header tab:checked { color: #ffffff;"
    "  box-shadow: inset 0 -2px #4fc3ff; }\n"
    "notebook.sigil-tabs > stack { background-color: transparent; }\n"
    ".scrolled-frame { border: 1px solid #283247; border-radius: 12px;"
    "  background-color: #0c111a; }\n"
    "textview.sigil-mono { background-color: #0c111a; color: #e8eef8; }\n"
    "textview.sigil-mono text { background-color: #0c111a; color: #e8eef8;"
    "  font-family: \"JetBrains Mono\", \"DejaVu Sans Mono\", \"Liberation Mono\", monospace;"
    "  font-size: 11pt; }\n"
    "textview.sigil-mono text:disabled { background-color: #0c111a; color: #c9d7ea; }\n"
    ".section-title { font-weight: 700; font-size: 13px; color: #c9d7ea; }\n"
    ".status-bar { padding: 8px 12px; border-radius: 10px; background-color: #151b28;"
    "  border: 1px solid #283247; color: #a9b8cf; font-size: 11.5px; }\n"
    ".status-ok { color: #7ee2a8; border-color: #2c5a40; }\n"
    ".status-err { color: #ff9aa2; border-color: #6a3038; }\n"
    ".warn { color: #d8b56b; font-size: 11px; }\n"
    "scrollbar { background-color: transparent; border: none; }\n"
    "scrollbar slider { background-color: #33415c; border-radius: 999px; min-width: 6px;"
    "  min-height: 6px; }\n"
    "scrollbar slider:hover { background-color: #4b6084; }\n";

static void set_status(SigilUi *ui, const char *msg, int kind) {
    if (!ui->status) return;
    GtkStyleContext *ctx = gtk_widget_get_style_context(ui->status);
    gtk_style_context_remove_class(ctx, "status-ok");
    gtk_style_context_remove_class(ctx, "status-err");
    if (kind > 0) gtk_style_context_add_class(ctx, "status-ok");
    else if (kind < 0) gtk_style_context_add_class(ctx, "status-err");
    gtk_label_set_text(GTK_LABEL(ui->status), msg);
}

static char *view_get_text(GtkWidget *view, size_t *len_out) {
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(buf, &start, &end);
    char *text = gtk_text_buffer_get_text(buf, &start, &end, FALSE);
    if (!text) text = g_strdup("");
    if (len_out) *len_out = strlen(text);
    return text;
}

static void view_set_text(GtkWidget *view, const char *text, size_t len) {
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    gtk_text_buffer_set_text(buf, text ? text : "", (gint)len);
}

static GtkWidget *make_text_view(gboolean editable) {
    GtkWidget *view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(view), editable);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(view), editable);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(view), 10);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(view), 10);
    gtk_text_view_set_accepts_tab(GTK_TEXT_VIEW(view), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(view), "sigil-mono");
    return view;
}

static GtkWidget *wrap_scrolled(GtkWidget *view) {
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw),
                                   GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(sw), GTK_SHADOW_NONE);
    gtk_container_add(GTK_CONTAINER(sw), view);
    gtk_widget_set_hexpand(sw, TRUE);
    gtk_widget_set_vexpand(sw, TRUE);
    gtk_widget_set_size_request(sw, -1, 150);
    gtk_style_context_add_class(gtk_widget_get_style_context(sw), "scrolled-frame");
    return sw;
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
    char msg[128];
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
        set_status(ui, "No seed to copy yet.", -1);
        return;
    }
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, -1);
    set_status(ui, "Seed copied to clipboard. Keep it private.", 0);
}

static void on_random_seed(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    uint8_t seed[SIGIL_SEED_MAX];
    if (sigil_random_seed(seed, SIGIL_SEED_GENERATED) != 0) {
        set_status(ui, "Could not read the OS random source.", -1);
        return;
    }
    char s[SIGIL_SEED_GENERATED + 1];
    memcpy(s, seed, SIGIL_SEED_GENERATED);
    s[SIGIL_SEED_GENERATED] = '\0';
    sigil_wipe(seed, sizeof seed);
    gtk_entry_set_text(GTK_ENTRY(ui->seed_entry), s);
    char msg[160];
    snprintf(msg, sizeof msg,
             "Fresh %u-character seed generated. Save it: without it the message cannot be decrypted.",
             (unsigned)SIGIL_SEED_GENERATED);
    set_status(ui, msg, 0);
}

static void on_copy_enc(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    size_t len = 0;
    char *text = view_get_text(ui->enc_output, &len);
    if (len == 0) {
        set_status(ui, "Nothing to copy yet.", -1);
        g_free(text);
        return;
    }
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, (gint)len);
    set_status(ui, "Ciphertext copied to clipboard.", 1);
    g_free(text);
}

static void on_copy_dec(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    size_t len = 0;
    char *text = view_get_text(ui->dec_output, &len);
    if (len == 0) {
        set_status(ui, "Nothing to copy yet.", -1);
        g_free(text);
        return;
    }
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, (gint)len);
    set_status(ui, ui->dec_is_hex ? "Hex view copied to clipboard."
                                  : "Plaintext copied to clipboard.", 1);
    g_free(text);
}

static char *text_display_bytes(const uint8_t *data, size_t len) {
    if (len == 0) return g_strdup("");
    if (len <= (size_t)G_MAXSSIZE && memchr(data, 0, len) == NULL &&
        g_utf8_validate((const char *)data, (gssize)len, NULL)) {
        return g_strndup((const char *)data, len);
    }
    return NULL;
}

static char *binary_display(const uint8_t *data, size_t len) {
    GString *s = g_string_new("Hex view (binary plaintext):\n");
    for (size_t i = 0; i < len; i++) {
        g_string_append_printf(s, "%02x ", (unsigned)data[i]);
        if ((i + 1u) % 16u == 0 && i + 1u < len) g_string_append_c(s, '\n');
    }
    return g_string_free(s, FALSE);
}

static void set_counts(SigilUi *ui) {
    size_t enc_len = 0, dec_len = 0;
    char *t = view_get_text(ui->enc_input, &enc_len);
    g_free(t);
    char buf[64];
    snprintf(buf, sizeof buf, "%zu bytes in", enc_len);
    gtk_label_set_text(GTK_LABEL(ui->enc_count), buf);

    t = view_get_text(ui->dec_input, &dec_len);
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
        set_status(ui, "Seed is not valid.", -1);
        return;
    }
    size_t in_len = 0;
    char *in = view_get_text(ui->enc_input, &in_len);
    char *ct = NULL;
    size_t ct_len = 0;
    if (sigil_message_encrypt(seed, seed_len, (const uint8_t *)in, in_len,
                              &ct, &ct_len) != 0) {
        set_status(ui, "Encryption failed. Check the seed and try again.", -1);
        g_free(in);
        return;
    }
    view_set_text(ui->enc_output, ct, ct_len);
    char msg[160];
    snprintf(msg, sizeof msg,
             "Encrypted %zu byte%s into %zu characters. Seed stays secret; ciphertext is safe to share.",
             in_len, in_len == 1 ? "" : "s", ct_len);
    set_status(ui, msg, 1);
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
        set_status(ui, "Seed is not valid.", -1);
        return;
    }
    size_t in_len = 0;
    char *in = view_get_text(ui->dec_input, &in_len);
    uint8_t *pt = NULL;
    size_t pt_len = 0;
    if (sigil_message_decrypt(seed, seed_len, in, in_len, &pt, &pt_len) != 0) {
        view_set_text(ui->dec_output, "", 0);
        ui->dec_is_hex = 0;
        set_status(ui, "Decryption failed: wrong seed, or the ciphertext was changed or truncated.", -1);
        gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec), "Copy plaintext");
        gtk_widget_set_sensitive(ui->btn_copy_dec, FALSE);
        g_free(in);
        return;
    }
    gboolean is_hex = FALSE;
    char *disp = text_display_bytes(pt, pt_len);
    if (!disp) {
        disp = binary_display(pt, pt_len);
        is_hex = TRUE;
    }
    ui->dec_is_hex = is_hex ? 1 : 0;
    gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec),
                         is_hex ? "Copy hex" : "Copy plaintext");
    view_set_text(ui->dec_output, disp, strlen(disp));
    char msg[160];
    if (is_hex) {
        snprintf(msg, sizeof msg, "Decrypted %zu bytes of binary plaintext (shown as hex).", pt_len);
    } else {
        snprintf(msg, sizeof msg, "Decrypted successfully: %zu byte%s.", pt_len,
                 pt_len == 1 ? "" : "s");
    }
    set_status(ui, msg, 1);
    gtk_widget_set_sensitive(ui->btn_copy_dec, TRUE);
    g_free(disp);
    g_free(in);
    free(pt);
}

static void on_clear_enc(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    view_set_text(ui->enc_input, "", 0);
    view_set_text(ui->enc_output, "", 0);
    gtk_widget_set_sensitive(ui->btn_copy_enc, FALSE);
    gtk_widget_set_sensitive(ui->btn_send_dec, FALSE);
    set_counts(ui);
    set_status(ui, "Encrypt tab cleared.", 0);
}

static void on_clear_dec(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    view_set_text(ui->dec_input, "", 0);
    view_set_text(ui->dec_output, "", 0);
    ui->dec_is_hex = 0;
    gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec), "Copy plaintext");
    gtk_widget_set_sensitive(ui->btn_copy_dec, FALSE);
    set_counts(ui);
    set_status(ui, "Decrypt tab cleared.", 0);
}

static void on_send_to_decrypt(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    size_t len = 0;
    char *text = view_get_text(ui->enc_output, &len);
    if (len == 0) {
        set_status(ui, "Encrypt something first.", -1);
        g_free(text);
        return;
    }
    view_set_text(ui->dec_input, text, len);
    g_free(text);
    view_set_text(ui->dec_output, "", 0);
    ui->dec_is_hex = 0;
    gtk_button_set_label(GTK_BUTTON(ui->btn_copy_dec), "Copy plaintext");
    gtk_widget_set_sensitive(ui->btn_copy_dec, FALSE);
    gtk_notebook_set_current_page(GTK_NOTEBOOK(ui->notebook), 1);
    set_counts(ui);
    set_status(ui, "Ciphertext moved to the Decrypt tab.", 0);
}

static void on_buffer_changed(GtkTextBuffer *buf, gpointer data) {
    (void)buf;
    set_counts((SigilUi *)data);
}

static gboolean on_key_press(GtkWidget *widget, GdkEventKey *event, gpointer data) {
    (void)widget;
    SigilUi *ui = (SigilUi *)data;
    if ((event->state & GDK_CONTROL_MASK) && event->keyval == GDK_KEY_Return) {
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

static GtkWidget *build_tab(SigilUi *ui, gboolean enc,
                            GtkWidget **input_out, GtkWidget **output_out,
                            GtkWidget **count_out, GtkWidget **action_out,
                            GtkWidget **clear_out, GtkWidget **copy_out) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(page, 12);
    gtk_widget_set_margin_start(page, 2);
    gtk_widget_set_margin_end(page, 2);

    GtkWidget *in_head = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *in_title = make_section_label(enc ? "Plaintext" : "Ciphertext");
    GtkWidget *count = make_dim_label("");
    gtk_box_pack_start(GTK_BOX(in_head), in_title, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(in_head), count, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), in_head, FALSE, FALSE, 0);

    GtkWidget *in_view = make_text_view(TRUE);
    GtkWidget *in_scroll = wrap_scrolled(in_view);
    gtk_box_pack_start(GTK_BOX(page), in_scroll, TRUE, TRUE, 0);

    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *action = gtk_button_new_with_label(enc ? "Encrypt" : "Decrypt");
    gtk_style_context_add_class(gtk_widget_get_style_context(action), "primary");
    GtkWidget *clear = gtk_button_new_with_label("Clear");
    gtk_box_pack_start(GTK_BOX(actions), action, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(actions), clear, FALSE, FALSE, 0);

    GtkWidget *copy = gtk_button_new_with_label(enc ? "Copy ciphertext" : "Copy plaintext");
    gtk_box_pack_end(GTK_BOX(actions), copy, FALSE, FALSE, 0);
    if (enc) {
        GtkWidget *send = gtk_button_new_with_label("Send to Decrypt");
        gtk_box_pack_end(GTK_BOX(actions), send, FALSE, FALSE, 0);
        g_object_set_data(G_OBJECT(ui->window), "send-dec", send);
        gtk_widget_set_sensitive(send, FALSE);
    }
    gtk_box_pack_start(GTK_BOX(page), actions, FALSE, FALSE, 0);

    GtkWidget *out_head = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *out_title = make_section_label(enc ? "Ciphertext (A-Z a-z 0-9 pairs)" : "Plaintext");
    gtk_box_pack_start(GTK_BOX(out_head), out_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), out_head, FALSE, FALSE, 0);

    GtkWidget *out_view = make_text_view(FALSE);
    GtkWidget *out_scroll = wrap_scrolled(out_view);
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

static void activate(GtkApplication *app, gpointer data) {
    (void)data;
    SigilUi *ui = g_new0(SigilUi, 1);

    ui->window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(ui->window), "ATLAS-Sigil");
    gtk_window_set_default_size(GTK_WINDOW(ui->window), 960, 780);
    gtk_widget_set_size_request(GTK_WIDGET(ui->window), 680, 560);
    gtk_window_set_icon_name(GTK_WINDOW(ui->window), "atlas-sigil");
    gtk_widget_set_name(ui->window, "sigil-window");
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->window), "sigil-window");
    gtk_window_set_role(GTK_WINDOW(ui->window), "atlas-sigil-gui");

    GtkSettings *settings = gtk_settings_get_default();
    if (settings) {
        g_object_set(settings, "gtk-application-prefer-dark-theme", TRUE, NULL);
    }

    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_data(provider, APP_CSS, -1, NULL);
    gtk_style_context_add_provider_for_screen(
        gdk_screen_get_default(), GTK_STYLE_PROVIDER(provider),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);

    GtkWidget *header = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(header), TRUE);
    gtk_header_bar_set_title(GTK_HEADER_BAR(header), "ATLAS-Sigil");
    gtk_header_bar_set_subtitle(GTK_HEADER_BAR(header), "from-scratch authenticated encryption · v0.1 prototype");
    gtk_style_context_add_class(gtk_widget_get_style_context(header), "sigil-header");
    gtk_window_set_titlebar(GTK_WINDOW(ui->window), header);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(root), "sigil-root");
    gtk_container_add(GTK_CONTAINER(ui->window), root);

    GtkWidget *seed_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_style_context_add_class(gtk_widget_get_style_context(seed_card), "seed-card");
    gtk_box_pack_start(GTK_BOX(root), seed_card, FALSE, FALSE, 0);

    GtkWidget *seed_head = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *seed_title = gtk_label_new("Seed");
    gtk_label_set_xalign(GTK_LABEL(seed_title), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(seed_title), "seed-title");
    GtkWidget *seed_note = gtk_label_new("secret · never leave in argv or logs");
    gtk_label_set_xalign(GTK_LABEL(seed_note), 1.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(seed_note), "dim");
    gtk_box_pack_start(GTK_BOX(seed_head), seed_title, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(seed_head), seed_note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card), seed_head, FALSE, FALSE, 0);

    GtkWidget *seed_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    ui->seed_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(ui->seed_entry), "8-32 characters: A-Z a-z 0-9 and specials");
    gtk_entry_set_visibility(GTK_ENTRY(ui->seed_entry), FALSE);
    gtk_entry_set_input_purpose(GTK_ENTRY(ui->seed_entry), GTK_INPUT_PURPOSE_PASSWORD);
    gtk_entry_set_max_length(GTK_ENTRY(ui->seed_entry), SIGIL_SEED_MAX);
    gtk_widget_set_hexpand(ui->seed_entry, TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->seed_entry), "sigil-entry");
    gtk_box_pack_start(GTK_BOX(seed_row), ui->seed_entry, TRUE, TRUE, 0);

    ui->seed_show = gtk_toggle_button_new_with_label("Show");
    gtk_box_pack_start(GTK_BOX(seed_row), ui->seed_show, FALSE, FALSE, 0);
    GtkWidget *random_btn = gtk_button_new_with_label("Random");
    gtk_box_pack_start(GTK_BOX(seed_row), random_btn, FALSE, FALSE, 0);
    GtkWidget *copy_seed = gtk_button_new_with_label("Copy");
    gtk_box_pack_start(GTK_BOX(seed_row), copy_seed, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card), seed_row, FALSE, FALSE, 0);

    ui->seed_status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(ui->seed_status), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(ui->seed_status), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(seed_card), ui->seed_status, FALSE, FALSE, 0);

    ui->notebook = gtk_notebook_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->notebook), "sigil-tabs");
    gtk_widget_set_vexpand(ui->notebook, TRUE);
    gtk_box_pack_start(GTK_BOX(root), ui->notebook, TRUE, TRUE, 0);

    GtkWidget *enc_clear = NULL, *enc_copy = NULL;
    GtkWidget *enc_page = build_tab(ui, TRUE, &ui->enc_input, &ui->enc_output,
                                    &ui->enc_count, &ui->btn_encrypt,
                                    &enc_clear, &enc_copy);
    ui->btn_copy_enc = enc_copy;
    gtk_notebook_append_page(GTK_NOTEBOOK(ui->notebook), enc_page,
                             gtk_label_new("Encrypt"));

    GtkWidget *dec_clear = NULL, *dec_copy = NULL;
    GtkWidget *dec_page = build_tab(ui, FALSE, &ui->dec_input, &ui->dec_output,
                                    &ui->dec_count, &ui->btn_decrypt,
                                    &dec_clear, &dec_copy);
    ui->btn_copy_dec = dec_copy;
    gtk_notebook_append_page(GTK_NOTEBOOK(ui->notebook), dec_page,
                             gtk_label_new("Decrypt"));

    ui->btn_send_dec = g_object_get_data(G_OBJECT(ui->window), "send-dec");

    ui->status = gtk_label_new("Ready. Enter a seed to begin.");
    gtk_label_set_xalign(GTK_LABEL(ui->status), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(ui->status), PANGO_ELLIPSIZE_END);
    gtk_style_context_add_class(gtk_widget_get_style_context(ui->status), "status-bar");
    gtk_box_pack_start(GTK_BOX(root), ui->status, FALSE, FALSE, 0);

    GtkWidget *warn = gtk_label_new(
        "Prototype only: custom cipher, fast KDF, unaudited. Do not protect real secrets.");
    gtk_label_set_xalign(GTK_LABEL(warn), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(warn), "warn");
    gtk_box_pack_start(GTK_BOX(root), warn, FALSE, FALSE, 0);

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

    g_signal_connect(ui->window, "key-press-event", G_CALLBACK(on_key_press), ui);

    update_seed_state(ui);
    set_counts(ui);
    gtk_widget_show_all(ui->window);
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
                   "Graphical front end for the ATLAS-Sigil v0.1 prototype.\n");
            return 0;
        }
    }
    GtkApplication *app = gtk_application_new("org.atlas.Sigil", SIGIL_APP_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
