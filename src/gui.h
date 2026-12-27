/* gui.h — shared state and helpers for the ATLAS-Sigil GTK3 desktop app.
 *
 * gui.c owns the shell, cyber backdrop/animation, shared widgets and the
 * legacy v0.1 Encrypt/Decrypt flow.  gui_v2.c owns the v2 pages (Keys, Seal,
 * Open, Sign, Verify, Inspect) and calls the linked from-scratch library
 * directly; neither file shells out to the CLI. */
#ifndef SG_GUI_H
#define SG_GUI_H

#include <gtk/gtk.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define SGUI_PAGE_COUNT 7
#define SGUI_PREVIEW_CAP (256u * 1024u)
#define SGUI_GLYPH_COUNT 24
#define SGUI_BG_COLS 16

typedef struct {
    char *tmp_path;
    char *target_path;
    int fd;
} SgUiOut;

typedef struct {
    GtkWidget *window;
    GtkWidget *backdrop;
    GtkWidget *shell;
    GtkWidget *logo;
    GtkWidget *stack;
    GtkWidget *nav[SGUI_PAGE_COUNT];
    GtkWidget *status;
    guint tick_id;
    gdouble phase;
    gdouble pulse;
    gint64 last_tick_us;
    gboolean animate;

    /* Cached backdrop surfaces (static base + composed frame), glow sprite and
     * pre-rendered glyph masks for the falling glyph rain. */
    cairo_surface_t *bg_base;
    cairo_surface_t *bg_frame;
    cairo_surface_t *glow_sprite;
    cairo_surface_t *glyph_img[SGUI_GLYPH_COUNT];
    cairo_surface_t *glyph_col[SGUI_BG_COLS];
    int glyph_col_px[SGUI_BG_COLS];
    int glyph_col_epoch[SGUI_BG_COLS];
    int glyph_col_w, glyph_col_h, glyph_col_screen_w;
    int bg_base_w, bg_base_h;
    int bg_frame_w, bg_frame_h;
    int glyph_w, glyph_h, glyph_baseline;
    double bg_phase, bg_pulse;
    gboolean bg_force_full;
    cairo_region_t *occ_region;
    int occ_w, occ_h;
    guint occ_ttl;
    gboolean occ_dirty;

    /* Legacy v0.1 Encrypt/Decrypt flow. */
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
    GtkWidget *notebook;
    int dec_is_hex;

    /* Keys page. */
    GtkWidget *key_priv_entry;
    GtkWidget *key_pub_entry;
    GtkWidget *key_pass_entry;
    GtkWidget *key_pass_show;
    GtkWidget *key_m_spin;
    GtkWidget *key_t_spin;
    GtkWidget *key_p_spin;
    GtkWidget *keygen_btn;
    GtkWidget *keyinfo_path_entry;
    GtkWidget *keyinfo_view;

    /* Seal page. */
    GtkWidget *seal_in_entry;
    GtkWidget *seal_out_entry;
    GtkWidget *seal_mode_combo;
    GtkWidget *seal_seed_box;
    GtkWidget *seal_recip_box;
    GtkWidget *seal_pass_entry;
    GtkWidget *seal_pass_show;
    GtkWidget *seal_m_spin;
    GtkWidget *seal_t_spin;
    GtkWidget *seal_p_spin;
    GtkWidget *seal_recips_view;
    GtkWidget *seal_sign_check;
    GtkWidget *seal_sign_box;
    GtkWidget *seal_sign_key_entry;
    GtkWidget *seal_sign_pass_entry;

    /* Open page. */
    GtkWidget *open_in_entry;
    GtkWidget *open_out_entry;
    GtkWidget *open_mode_combo;
    GtkWidget *open_seed_box;
    GtkWidget *open_key_box;
    GtkWidget *open_pass_entry;
    GtkWidget *open_pass_show;
    GtkWidget *open_key_entry;
    GtkWidget *open_key_pass_entry;
    GtkWidget *open_signer_box;
    GtkWidget *open_signer_entry;
    GtkWidget *open_allow_legacy_check;
    GtkWidget *open_preview;

    /* Sign page. */
    GtkWidget *sign_in_entry;
    GtkWidget *sign_out_entry;
    GtkWidget *sign_key_entry;
    GtkWidget *sign_key_pass_entry;

    /* Verify page. */
    GtkWidget *verify_in_entry;
    GtkWidget *verify_sig_entry;
    GtkWidget *verify_pub_entry;
    GtkWidget *verify_allow_legacy_check;
    GtkWidget *verify_result;

    /* Inspect page. */
    GtkWidget *inspect_in_entry;
    GtkWidget *inspect_view;
} SigilUi;

/* ---- shell, shared widgets and helpers (gui.c) ---- */
void sgui_set_status(SigilUi *ui, const char *msg, int kind);
void sgui_pulse(SigilUi *ui);

char *sgui_view_get_text(GtkWidget *view, size_t *len_out);
void sgui_view_set_text(GtkWidget *view, const char *text, size_t len);
GtkWidget *sgui_make_text_view(gboolean editable);
GtkWidget *sgui_scrolled(GtkWidget *view, int min_height);
GtkWidget *sgui_card_new(const char *title, const char *hint);
GtkWidget *sgui_field_new(const char *label, GtkWidget *widget, GtkWidget *extra);
GtkWidget *sgui_entry_new(const char *placeholder, gboolean password);
GtkWidget *sgui_button_new(const char *label, const char *style_class);
GtkWidget *sgui_row_new(int spacing);
GtkWidget *sgui_browse_button(SigilUi *ui, GtkWidget *entry, gboolean save,
                              const char *label);
GtkWidget *sgui_spin_new(double min, double max, double step, double value);
guint32 sgui_spin_u32(GtkWidget *spin);
GtkWidget *sgui_combo_new(const char *const *items, int n_items, int active);
GtkWidget *sgui_page_new(const char *eyebrow, const char *title,
                         const char *subtitle);
GtkWidget *sgui_page_body(GtkWidget *page);
char *sgui_entry_text_trimmed(GtkWidget *entry);
void sgui_clear_entry(GtkWidget *entry);

/* Returns a newly allocated display string (text or labelled hex view). */
char *sgui_display_bytes(const uint8_t *data, size_t len, gboolean *is_hex);

/* File and path helpers. */
int sgui_read_small_file(const char *what, const char *path, uint8_t *buf,
                         size_t cap, size_t *len_out, char *err, size_t err_n);
int sgui_read_prefix(const char *path, size_t cap, uint8_t **data_out,
                     size_t *len_out, uint64_t *file_size_out, char *err,
                     size_t err_n);
int sgui_write_all(int fd, const void *buf, size_t n);
gboolean sgui_paths_collide(const char *a, const char *b);
gboolean sgui_confirm_overwrite(SigilUi *ui, const char *path);
int sgui_check_output(SigilUi *ui, const char *path, const char *what,
                      char *err, size_t err_n);
int sgui_out_open(SgUiOut *out, const char *target, mode_t mode, char *err,
                  size_t err_n);
int sgui_out_commit(SgUiOut *out, char *err, size_t err_n);
void sgui_out_abort(SgUiOut *out);

/* ---- v2 pages (gui_v2.c) ---- */
GtkWidget *sgui_build_keys_page(SigilUi *ui);
GtkWidget *sgui_build_seal_page(SigilUi *ui);
GtkWidget *sgui_build_open_page(SigilUi *ui);
GtkWidget *sgui_build_sign_page(SigilUi *ui);
GtkWidget *sgui_build_verify_page(SigilUi *ui);
GtkWidget *sgui_build_inspect_page(SigilUi *ui);

#endif /* SG_GUI_H */
