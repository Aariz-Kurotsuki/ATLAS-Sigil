/* gui_v2.c — v2 pages for the ATLAS-Sigil GTK3 desktop app.
 *
 * Keys (keygen + key-file inspect), Seal, Open, Sign, Verify and Inspect.
 * Everything calls the from-scratch library in-process; nothing shells out
 * to the CLI.  Secret material is wiped after use and never displayed. */
#include "gui.h"

#include "curve25519.h"
#include "engine.h"
#include "mldsa.h"
#include "sha2.h"
#include "sigil2.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------- shared v2 helpers ---------------------------------------------- */

static char *hex_encode(const uint8_t *p, size_t n) {
    GString *s = g_string_sized_new(n * 2u + 1u);
    for (size_t i = 0; i < n; i++) g_string_append_printf(s, "%02x", (unsigned)p[i]);
    return g_string_free(s, FALSE);
}

static char *fingerprint_sha256(const uint8_t *p, size_t n) {
    uint8_t d[SG_SHA256_DIGEST];
    sg_sha256(p, n, d);
    return hex_encode(d, sizeof d);
}

static uint32_t le32_at(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void on_pass_show_toggled(GtkToggleButton *btn, gpointer data) {
    GtkWidget *entry = (GtkWidget *)data;
    gboolean active = gtk_toggle_button_get_active(btn);
    if (entry) gtk_entry_set_visibility(GTK_ENTRY(entry), active);
    gtk_button_set_label(GTK_BUTTON(btn), active ? "Hide" : "Show");
}

static GtkWidget *pass_show_button(GtkWidget *entry) {
    GtkWidget *btn = gtk_toggle_button_new_with_label("Show");
    gtk_style_context_add_class(gtk_widget_get_style_context(btn), "ghost");
    g_signal_connect(btn, "toggled", G_CALLBACK(on_pass_show_toggled), entry);
    return btn;
}

static GtkWidget *hint_label(const char *text, const char *style_class) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(l), 96);
    gtk_style_context_add_class(gtk_widget_get_style_context(l),
                                style_class ? style_class : "dim");
    return l;
}

static int entry_path(GtkWidget *entry, const char *empty_msg, char **out,
                      char *err, size_t err_n) {
    *out = NULL;
    char *p = sgui_entry_text_trimmed(entry);
    if (!*p) {
        snprintf(err, err_n, "%s", empty_msg);
        g_free(p);
        return -1;
    }
    *out = p;
    return 0;
}

static int copy_pass(GtkWidget *entry, const char *label,
                     uint8_t pass[SG2_PASSPHRASE_MAX], size_t *len_out,
                     char *err, size_t err_n) {
    const char *s = gtk_entry_get_text(GTK_ENTRY(entry));
    size_t len = strlen(s);
    if (len < SG2_PASSPHRASE_MIN || len > SG2_PASSPHRASE_MAX) {
        snprintf(err, err_n, "%s must be 16-256 bytes (currently %zu).", label, len);
        return -1;
    }
    memcpy(pass, s, len);
    *len_out = len;
    return 0;
}

/* Load a secret identity: plain ASK1/ASK2, or ASKE unlocked with pass (may
 * be NULL).  A passphrase supplied with a plain key is rejected. */
static int gui_load_secret(const char *what, const char *path, const char *pass,
                           sg2_secret_id *sec, char *err, size_t err_n) {
    uint8_t buf[SG2_KEYFILE_SIZE];
    size_t len = 0, plen = pass ? strlen(pass) : 0;
    int rc = -1;
    memset(sec, 0, sizeof *sec);
    if (sgui_read_small_file(what, path, buf, sizeof buf, &len, err, err_n) != 0)
        goto done;
    if (sg2_keyfile_is_encrypted(buf, len)) {
        char kerr[160];
        kerr[0] = 0;
        if (!pass || plen == 0) {
            snprintf(err, err_n, "%s is encrypted; enter the key passphrase", what);
            goto done;
        }
        if (plen < SG2_PASSPHRASE_MIN || plen > SG2_PASSPHRASE_MAX) {
            snprintf(err, err_n, "key passphrase must be 16-256 bytes");
            goto done;
        }
        if (sg2_keyfile_unwrap(sec, buf, len, (const uint8_t *)pass, plen,
                               kerr, sizeof kerr) != 0) {
            snprintf(err, err_n, "cannot unlock %s: %s", what,
                     kerr[0] ? kerr : "invalid encrypted key file");
            goto done;
        }
    } else if (pass && plen > 0) {
        snprintf(err, err_n, "%s is not encrypted; clear the key passphrase field", what);
        goto done;
    } else if (sg2_secret_id_decode(sec, buf, len) != 0) {
        snprintf(err, err_n, "%s is not a valid private key file", what);
        goto done;
    }
    rc = 0;
done:
    if (rc != 0) sigil_wipe(sec, sizeof *sec);
    sigil_wipe(buf, sizeof buf);
    return rc;
}

static int gui_load_public(const char *what, const char *path, sg2_public_id *pub,
                           char *err, size_t err_n) {
    uint8_t buf[SG2_ID_PUBLIC_SIZE];
    size_t len = 0;
    memset(pub, 0, sizeof *pub);
    if (sgui_read_small_file(what, path, buf, sizeof buf, &len, err, err_n) != 0)
        return -1;
    if (sg2_public_id_decode(pub, buf, len) != 0) {
        snprintf(err, err_n, "%s is not a valid public identity file", what);
        memset(pub, 0, sizeof *pub);
        return -1;
    }
    return 0;
}

/* ---------- Keys page: keygen + key-file inspect --------------------------- */

static void on_keygen(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[240];
    err[0] = 0;
    char *priv_path = NULL, *pub_path = NULL;
    uint8_t rnd[SG2_ID_RANDOM_SIZE], krnd[SG2_KEYFILE_RANDOM_SIZE];
    uint8_t priv_buf[SG2_KEYFILE_SIZE], pub_buf[SG2_ID_PUBLIC_SIZE];
    uint8_t pass[SG2_PASSPHRASE_MAX];
    size_t pass_len = 0, priv_len = 0;
    sg2_secret_id sec;
    sg2_public_id pubid;
    SgUiOut so = {NULL, NULL, -1}, po = {NULL, NULL, -1};
    int rc = -1;

    memset(rnd, 0, sizeof rnd);
    memset(krnd, 0, sizeof krnd);
    memset(pass, 0, sizeof pass);
    memset(&sec, 0, sizeof sec);
    memset(&pubid, 0, sizeof pubid);

    if (entry_path(ui->key_priv_entry, "Choose a private key output file.", &priv_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->key_pub_entry, "Choose a public identity output file.", &pub_path, err, sizeof err) != 0) goto cleanup;
    if (sgui_paths_collide(priv_path, pub_path)) {
        snprintf(err, sizeof err, "The private key and public identity must be different files.");
        goto cleanup;
    }
    const char *pass_text = gtk_entry_get_text(GTK_ENTRY(ui->key_pass_entry));
    int encrypted = pass_text[0] != 0;
    if (encrypted && copy_pass(ui->key_pass_entry, "Key passphrase", pass, &pass_len, err, sizeof err) != 0) goto cleanup;
    uint32_t km = sgui_spin_u32(ui->key_m_spin);
    uint32_t kt = sgui_spin_u32(ui->key_t_spin);
    uint32_t kp = sgui_spin_u32(ui->key_p_spin);
    if (encrypted) {
        if (km < SG2_ARGON_M_MIN_KIB || km > SG2_ARGON_M_MAX_KIB) {
            snprintf(err, sizeof err, "Argon2 memory must be 8192-262144 KiB.");
            goto cleanup;
        }
        if (kt < 1 || kt > SG2_ARGON_T_MAX) {
            snprintf(err, sizeof err, "Argon2 iterations must be 1-64.");
            goto cleanup;
        }
        if (kp < 1 || kp > SG2_ARGON_P_MAX) {
            snprintf(err, sizeof err, "Argon2 lanes must be 1-16.");
            goto cleanup;
        }
    }
    if (sgui_check_output(ui, priv_path, "the private key file", err, sizeof err) != 0) goto cleanup;
    if (sgui_check_output(ui, pub_path, "the public identity file", err, sizeof err) != 0) goto cleanup;

    if (sigil_random_bytes(rnd, sizeof rnd) != 0) {
        snprintf(err, sizeof err, "Cannot read the OS random source.");
        goto cleanup;
    }
    if (sg2_id_generate(&sec, &pubid, rnd) != 0) {
        snprintf(err, sizeof err, "Key generation failed.");
        goto cleanup;
    }
    sigil_wipe(rnd, sizeof rnd);
    if (encrypted) {
        char kerr[160];
        kerr[0] = 0;
        if (sigil_random_bytes(krnd, sizeof krnd) != 0) {
            snprintf(err, sizeof err, "Cannot read the OS random source.");
            goto cleanup;
        }
        if (sg2_keyfile_wrap(priv_buf, &sec, pass, pass_len, km, kt, kp,
                             krnd, kerr, sizeof kerr) != 0) {
            snprintf(err, sizeof err, "Key encryption failed: %s",
                     kerr[0] ? kerr : "invalid parameters");
            goto cleanup;
        }
        priv_len = SG2_KEYFILE_SIZE;
    } else {
        priv_len = sg2_secret_id_encode(priv_buf, &sec);
        if (priv_len == 0) {
            snprintf(err, sizeof err, "Key encoding failed.");
            goto cleanup;
        }
    }
    sg2_public_id_encode(pub_buf, &pubid);

    if (sgui_out_open(&so, priv_path, 0600, err, sizeof err) != 0) goto cleanup;
    if (sgui_out_open(&po, pub_path, 0644, err, sizeof err) != 0) goto cleanup;
    if (sgui_write_all(so.fd, priv_buf, priv_len) != 0 ||
        sgui_write_all(po.fd, pub_buf, SG2_ID_PUBLIC_SIZE) != 0) {
        snprintf(err, sizeof err, "Cannot write key files: %s", strerror(errno));
        goto cleanup;
    }
    if (sgui_out_commit(&po, err, sizeof err) != 0) goto cleanup;
    if (sgui_out_commit(&so, err, sizeof err) != 0) {
        (void)unlink(pub_path);
        goto cleanup;
    }
    rc = 0;

cleanup:
    if (so.fd >= 0 || so.tmp_path) sgui_out_abort(&so);
    if (po.fd >= 0 || po.tmp_path) sgui_out_abort(&po);
    sigil_wipe(rnd, sizeof rnd);
    sigil_wipe(krnd, sizeof krnd);
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(priv_buf, sizeof priv_buf);
    sigil_wipe(&sec, sizeof sec);
    if (rc == 0) {
        char msg[240];
        snprintf(msg, sizeof msg,
                 "Generated %s identity. Private key (0600): %s — back it up; the public identity is %s.",
                 encrypted ? "passphrase-protected (ASKE)" : "plaintext (ASK2)",
                 priv_path ? priv_path : "?", pub_path ? pub_path : "?");
        sgui_set_status(ui, msg, 1);
    } else {
        sgui_set_status(ui, err[0] ? err : "Key generation failed.", -1);
    }
    g_free(priv_path);
    g_free(pub_path);
}

static void on_keyinfo(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[200];
    err[0] = 0;
    char *path = sgui_entry_text_trimmed(ui->keyinfo_path_entry);
    if (!*path) {
        sgui_set_status(ui, "Choose a key file to inspect.", -1);
        g_free(path);
        return;
    }
    uint8_t buf[SG2_ID_PUBLIC_SIZE];
    size_t len = 0;
    if (sgui_read_small_file("key file", path, buf, sizeof buf, &len, err, sizeof err) != 0) {
        sgui_view_set_text(ui->keyinfo_view, "", 0);
        sgui_set_status(ui, err, -1);
        g_free(path);
        return;
    }
    GString *s = g_string_new("");
    g_string_append_printf(s, "file: %s\nsize: %zu bytes\n\n", path, len);
    int ok = 0;
    if (sg2_keyfile_is_encrypted(buf, len)) {
        g_string_append_printf(
            s,
            "kind: encrypted private key (ASKE)\nversion: %u\nkdf: Argon2id (m=%u KiB, t=%u, p=%u)\nsealed payload: ASK2 secret identity (2501 bytes)\nunlock: passphrase required (16-256 bytes); secret not inspected\n",
            (unsigned)buf[4], (unsigned)le32_at(buf + 5),
            (unsigned)le32_at(buf + 9), (unsigned)le32_at(buf + 13));
        ok = 1;
    } else {
        sg2_secret_id sec;
        memset(&sec, 0, sizeof sec);
        if (sg2_secret_id_decode(&sec, buf, len) == 0) {
            sg2_public_id pub;
            memset(&pub, 0, sizeof pub);
            g_string_append_printf(
                s,
                "kind: private identity (%s)\nversion: %d\nalgorithms: Ed25519 + X25519 + ML-KEM-768%s\n",
                sec.has_mldsa ? "ASK2" : "ASK1", sec.has_mldsa ? 2 : 1,
                sec.has_mldsa ? " + ML-DSA-65 (hybrid signing available)"
                              : " (legacy; no ML-DSA-65 key)");
            if (sg2_id_public_from_secret(&pub, &sec) == 0) {
                uint8_t enc[SG2_ID_PUBLIC_SIZE];
                size_t elen = sg2_public_id_encode(enc, &pub);
                char *fp = fingerprint_sha256(enc, elen);
                char *edhex = hex_encode(pub.ed_pub, 32);
                g_string_append_printf(
                    s,
                    "derived Ed25519 public key: %s\nderived public identity fingerprint (SHA-256): %s\n",
                    edhex, fp);
                g_free(fp);
                g_free(edhex);
                sigil_wipe(enc, sizeof enc);
            }
            sigil_wipe(&sec, sizeof sec);
            sigil_wipe(&pub, sizeof pub);
            ok = 1;
        } else {
            sg2_public_id pub;
            memset(&pub, 0, sizeof pub);
            if (sg2_public_id_decode(&pub, buf, len) == 0) {
                char *fp = fingerprint_sha256(buf, len);
                char *edhex = hex_encode(pub.ed_pub, 32);
                g_string_append_printf(
                    s,
                    "kind: public identity (%s)\nversion: %d\nalgorithms: Ed25519 + X25519 + ML-KEM-768%s\nEd25519 public key: %s\nidentity fingerprint (SHA-256): %s\n",
                    pub.has_mldsa ? "ASP2" : "ASP1", pub.has_mldsa ? 2 : 1,
                    pub.has_mldsa ? " + ML-DSA-65" : " (legacy)", edhex, fp);
                if (pub.has_mldsa) {
                    char *pqfp = fingerprint_sha256(pub.mldsa_pk, SG_MLDSA65_PK_BYTES);
                    g_string_append_printf(s, "ML-DSA-65 public key fingerprint (SHA-256): %s\n", pqfp);
                    g_free(pqfp);
                }
                g_free(fp);
                g_free(edhex);
                ok = 1;
            }
        }
    }
    sigil_wipe(buf, sizeof buf);
    if (ok) {
        sgui_view_set_text(ui->keyinfo_view, s->str, s->len);
        sgui_set_status(ui, "Key file inspected (secret material is never displayed).", 1);
    } else {
        sgui_view_set_text(ui->keyinfo_view, "", 0);
        sgui_set_status(ui, "Not a recognised ATLAS-Sigil key file.", -1);
    }
    g_string_free(s, TRUE);
    g_free(path);
}

GtkWidget *sgui_build_keys_page(SigilUi *ui) {
    GtkWidget *scroll = sgui_page_new(
        "06 · KEYS", "Identity vault",
        "Generate hybrid v2 identities (Ed25519 + X25519 + ML-KEM-768 + ML-DSA-65) and inspect key files. Private keys are written atomically with mode 0600; an optional passphrase wraps them as ASKE (Argon2id + XChaCha20-Poly1305).");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *gen = sgui_card_new("Generate identity", "ASK2 private · ASP2 public");
    ui->key_priv_entry = sgui_entry_new("path/to/private.key", FALSE);
    ui->key_pub_entry = sgui_entry_new("path/to/public.asp2", FALSE);
    ui->key_pass_entry = sgui_entry_new("optional · 16-256 bytes to encrypt as ASKE", TRUE);
    gtk_box_pack_start(GTK_BOX(gen),
        sgui_field_new("Private key file (mode 0600)", ui->key_priv_entry,
                       sgui_browse_button(ui, ui->key_priv_entry, TRUE, "Save…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(gen),
        sgui_field_new("Public identity file (mode 0644)", ui->key_pub_entry,
                       sgui_browse_button(ui, ui->key_pub_entry, TRUE, "Save…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(gen),
        sgui_field_new("Key passphrase (optional)", ui->key_pass_entry,
                       pass_show_button(ui->key_pass_entry)),
        FALSE, FALSE, 0);

    GtkWidget *argon_row = sgui_row_new(10);
    ui->key_m_spin = sgui_spin_new(SG2_ARGON_M_MIN_KIB, SG2_ARGON_M_MAX_KIB, 1024, SG2_ARGON_M_DEFAULT_KIB);
    ui->key_t_spin = sgui_spin_new(1, SG2_ARGON_T_MAX, 1, SG2_ARGON_T_DEFAULT);
    ui->key_p_spin = sgui_spin_new(1, SG2_ARGON_P_MAX, 1, SG2_ARGON_P_DEFAULT);
    GtkWidget *kf1 = sgui_field_new("Argon2 memory (KiB)", ui->key_m_spin, NULL);
    GtkWidget *kf2 = sgui_field_new("Argon2 iterations", ui->key_t_spin, NULL);
    GtkWidget *kf3 = sgui_field_new("Argon2 lanes", ui->key_p_spin, NULL);
    gtk_widget_set_hexpand(kf1, TRUE);
    gtk_widget_set_hexpand(kf2, TRUE);
    gtk_widget_set_hexpand(kf3, TRUE);
    gtk_box_pack_start(GTK_BOX(argon_row), kf1, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(argon_row), kf2, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(argon_row), kf3, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(gen), argon_row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(gen),
        hint_label("Argon2id settings apply only when a passphrase is set. Leave the passphrase empty for a plaintext ASK2 file. ASK2 keys can create hybrid signatures; ASK1 keys cannot.", "dim"),
        FALSE, FALSE, 0);

    GtkWidget *gen_row = sgui_row_new(8);
    ui->keygen_btn = sgui_button_new("Generate key pair", "primary");
    gtk_box_pack_start(GTK_BOX(gen_row), ui->keygen_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(gen), gen_row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), gen, FALSE, FALSE, 0);

    GtkWidget *info = sgui_card_new("Inspect key file", "local read-only");
    ui->keyinfo_path_entry = sgui_entry_new("path/to/key-or-identity", FALSE);
    GtkWidget *read_btn = sgui_button_new("Read key", NULL);
    gtk_box_pack_start(GTK_BOX(info),
        sgui_field_new("Key file (ASK1/ASK2/ASKE/ASP1/ASP2)", ui->keyinfo_path_entry,
                       sgui_browse_button(ui, ui->keyinfo_path_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(info), read_btn, FALSE, FALSE, 0);
    ui->keyinfo_view = sgui_make_text_view(FALSE);
    gtk_box_pack_start(GTK_BOX(info), sgui_scrolled(ui->keyinfo_view, 210), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(body), info, TRUE, TRUE, 0);

    g_signal_connect(ui->keygen_btn, "clicked", G_CALLBACK(on_keygen), ui);
    g_signal_connect(read_btn, "clicked", G_CALLBACK(on_keyinfo), ui);
    return scroll;
}

/* Card that show_all() must not force visible; children are shown once here
 * so later set_visible() toggles work after the window is shown. */
static void finalize_toggle_card(GtkWidget *card) {
    gtk_widget_show_all(card);
    gtk_widget_set_no_show_all(card, TRUE);
}

/* ---------- Seal page ------------------------------------------------------ */

static void update_seal_visibility(SigilUi *ui) {
    if (!ui->seal_mode_combo) return;
    int mode = gtk_combo_box_get_active(GTK_COMBO_BOX(ui->seal_mode_combo));
    gboolean recip = (mode == 1);
    if (ui->seal_seed_box) gtk_widget_set_visible(ui->seal_seed_box, !recip);
    if (ui->seal_recip_box) gtk_widget_set_visible(ui->seal_recip_box, recip);
    if (ui->seal_sign_check) {
        gtk_widget_set_sensitive(ui->seal_sign_check, recip);
        if (!recip && gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui->seal_sign_check))) {
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(ui->seal_sign_check), FALSE);
        }
    }
    if (ui->seal_sign_box) {
        gboolean sign_on = ui->seal_sign_check &&
            gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui->seal_sign_check));
        gtk_widget_set_visible(ui->seal_sign_box, recip && sign_on);
    }
}

static void on_seal_mode_changed(GtkComboBox *combo, gpointer data) {
    (void)combo;
    update_seal_visibility((SigilUi *)data);
}

static void on_seal_sign_toggled(GtkToggleButton *btn, gpointer data) {
    (void)btn;
    update_seal_visibility((SigilUi *)data);
}

static void on_seal(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[280];
    err[0] = 0;
    char *in_path = NULL, *out_path = NULL;
    char **recip_paths = NULL;
    size_t n_recip_paths = 0;
    sg2_public_id *recips = NULL;
    sg2_secret_id signer;
    sg2_options opt;
    SgUiOut out = {NULL, NULL, -1};
    int in_fd = -1, rc = -1;
    uint8_t pass[SG2_PASSPHRASE_MAX];
    uint8_t rnd[32 + 64 * SG2_MULTI_MAX_RECIPIENTS];
    uint8_t sign_rnd[SG_MLDSA65_RND_BYTES];
    size_t pass_len = 0, rnd_len = 0;

    memset(&signer, 0, sizeof signer);
    memset(pass, 0, sizeof pass);
    memset(rnd, 0, sizeof rnd);
    memset(sign_rnd, 0, sizeof sign_rnd);
    sg2_options_init(&opt);

    if (entry_path(ui->seal_in_entry, "Choose an input file to seal.", &in_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->seal_out_entry, "Choose an output envelope file.", &out_path, err, sizeof err) != 0) goto cleanup;
    if (sgui_paths_collide(in_path, out_path)) {
        snprintf(err, sizeof err, "The output envelope must not overwrite the input file.");
        goto cleanup;
    }
    int mode = gtk_combo_box_get_active(GTK_COMBO_BOX(ui->seal_mode_combo));
    if (mode == 0) {
        if (copy_pass(ui->seal_pass_entry, "Passphrase", pass, &pass_len, err, sizeof err) != 0) goto cleanup;
        uint32_t m = sgui_spin_u32(ui->seal_m_spin);
        uint32_t t = sgui_spin_u32(ui->seal_t_spin);
        uint32_t p = sgui_spin_u32(ui->seal_p_spin);
        if (m < SG2_ARGON_M_MIN_KIB || m > SG2_ARGON_M_MAX_KIB) {
            snprintf(err, sizeof err, "Argon2 memory must be 8192-262144 KiB.");
            goto cleanup;
        }
        if (t < 1 || t > SG2_ARGON_T_MAX) {
            snprintf(err, sizeof err, "Argon2 iterations must be 1-64.");
            goto cleanup;
        }
        if (p < 1 || p > SG2_ARGON_P_MAX) {
            snprintf(err, sizeof err, "Argon2 lanes must be 1-16.");
            goto cleanup;
        }
        opt.mode = SG2_MODE_SEED;
        opt.passphrase = pass;
        opt.passphrase_len = pass_len;
        opt.argon_m_kib = m;
        opt.argon_t = t;
        opt.argon_p = p;
        rnd_len = SG2_SALT_SIZE;
    } else if (mode == 1) {
        size_t text_len = 0;
        char *text = sgui_view_get_text(ui->seal_recips_view, &text_len);
        char *saveptr = NULL;
        for (char *line = strtok_r(text, "\r\n", &saveptr); line;
             line = strtok_r(NULL, "\r\n", &saveptr)) {
            g_strstrip(line);
            if (!*line) continue;
            if (n_recip_paths >= SG2_MULTI_MAX_RECIPIENTS) {
                snprintf(err, sizeof err, "Too many recipient keys (maximum %u).",
                         (unsigned)SG2_MULTI_MAX_RECIPIENTS);
                g_free(text);
                goto cleanup;
            }
            char **np = g_renew(char *, recip_paths, n_recip_paths + 1u);
            if (!np) {
                snprintf(err, sizeof err, "Out of memory.");
                g_free(text);
                goto cleanup;
            }
            recip_paths = np;
            recip_paths[n_recip_paths] = g_strdup(line);
            if (!recip_paths[n_recip_paths]) {
                snprintf(err, sizeof err, "Out of memory.");
                g_free(text);
                goto cleanup;
            }
            n_recip_paths++;
        }
        g_free(text);
        if (n_recip_paths == 0) {
            snprintf(err, sizeof err, "Add at least one recipient public identity path (one per line).");
            goto cleanup;
        }
        recips = calloc(n_recip_paths, sizeof *recips);
        if (!recips) {
            snprintf(err, sizeof err, "Out of memory.");
            goto cleanup;
        }
        for (size_t k = 0; k < n_recip_paths; k++) {
            if (sgui_paths_collide(out_path, recip_paths[k])) {
                snprintf(err, sizeof err, "The output envelope must not overwrite a recipient public key.");
                goto cleanup;
            }
            if (gui_load_public("recipient public key", recip_paths[k], &recips[k], err, sizeof err) != 0)
                goto cleanup;
        }
        if (n_recip_paths == 1) {
            opt.mode = SG2_MODE_RECIPIENT;
            opt.recipient = &recips[0];
            rnd_len = 64;
        } else {
            opt.mode = SG2_MODE_MULTI;
            opt.recipients = recips;
            opt.recipient_count = n_recip_paths;
            rnd_len = 32u + 64u * n_recip_paths;
        }
        if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui->seal_sign_check))) {
            char *sk = sgui_entry_text_trimmed(ui->seal_sign_key_entry);
            if (!*sk) {
                snprintf(err, sizeof err, "Choose a signing private key, or untick the sender signature option.");
                g_free(sk);
                goto cleanup;
            }
            if (sgui_paths_collide(out_path, sk)) {
                snprintf(err, sizeof err, "The output envelope must not overwrite the signing key.");
                g_free(sk);
                goto cleanup;
            }
            const char *kpass = gtk_entry_get_text(GTK_ENTRY(ui->seal_sign_pass_entry));
            int lr = gui_load_secret("signing key", sk, kpass, &signer, err, sizeof err);
            g_free(sk);
            if (lr != 0) goto cleanup;
            if (!signer.has_mldsa) {
                snprintf(err, sizeof err, "The signing key is legacy ASK1 with no ML-DSA-65 key; hybrid signing requires an ASK2 key.");
                goto cleanup;
            }
            if (sigil_random_bytes(sign_rnd, sizeof sign_rnd) != 0) {
                snprintf(err, sizeof err, "Cannot read the OS random source.");
                goto cleanup;
            }
            opt.sign_seed = signer.ed_seed;
            opt.sign_mldsa_seed = signer.mldsa_seed;
            opt.sign_mldsa_rnd = sign_rnd;
        }
    } else {
        snprintf(err, sizeof err, "Choose a seal mode.");
        goto cleanup;
    }

    if (sgui_check_output(ui, out_path, "the envelope", err, sizeof err) != 0) goto cleanup;
    if (sigil_random_bytes(rnd, rnd_len) != 0) {
        snprintf(err, sizeof err, "Cannot read the OS random source.");
        goto cleanup;
    }
    in_fd = open(in_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) {
        snprintf(err, sizeof err, "Cannot open input: %s", strerror(errno));
        goto cleanup;
    }
    if (sgui_out_open(&out, out_path, 0644, err, sizeof err) != 0) goto cleanup;
    err[0] = 0;
    if (sg2_seal_fd(in_fd, out.fd, &opt, rnd, rnd_len, err, sizeof err) != 0) {
        if (!err[0]) snprintf(err, sizeof err, "Seal failed (I/O error).");
        goto cleanup;
    }
    if (sgui_out_commit(&out, err, sizeof err) != 0) goto cleanup;
    rc = 0;

cleanup:
    if (out.fd >= 0 || out.tmp_path) sgui_out_abort(&out);
    if (in_fd >= 0) close(in_fd);
    if (recip_paths) {
        for (size_t k = 0; k < n_recip_paths; k++) g_free(recip_paths[k]);
        g_free(recip_paths);
    }
    if (recips) {
        sigil_wipe(recips, n_recip_paths * sizeof *recips);
        free(recips);
    }
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(&signer, sizeof signer);
    sigil_wipe(rnd, sizeof rnd);
    sigil_wipe(sign_rnd, sizeof sign_rnd);
    if (rc == 0) {
        const char *mname = opt.mode == SG2_MODE_SEED ? "passphrase (Argon2id seed)" :
                            opt.mode == SG2_MODE_RECIPIENT ? "recipient (X25519 + ML-KEM-768)" :
                            "multi-recipient (X25519 + ML-KEM-768)";
        char msg[240];
        snprintf(msg, sizeof msg, "Sealed %s envelope%s to %s.", mname,
                 opt.sign_seed ? " with a hybrid sender signature" : "",
                 out_path ? out_path : "?");
        sgui_set_status(ui, msg, 1);
    } else {
        sgui_set_status(ui, err[0] ? err : "Seal failed.", -1);
    }
    g_free(in_path);
    g_free(out_path);
}

GtkWidget *sgui_build_seal_page(SigilUi *ui) {
    static const char *const SEAL_MODES[] = {
        "Passphrase (Argon2id seed)", "Recipient public key(s)"
    };
    GtkWidget *scroll = sgui_page_new(
        "02 · SEAL", "Seal a message",
        "Write a v2 binary envelope in-process. Passphrase mode derives a key with Argon2id + HKDF-SHA512; recipient mode uses hybrid X25519 + ML-KEM-768. Recipient envelopes can also carry a hybrid Ed25519 + ML-DSA-65 sender signature.");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *io = sgui_card_new("Input & output", "binary v2 envelope · 1 MiB chunks");
    ui->seal_in_entry = sgui_entry_new("path/to/plaintext.bin", FALSE);
    ui->seal_out_entry = sgui_entry_new("path/to/message.sg2", FALSE);
    ui->seal_mode_combo = sgui_combo_new(SEAL_MODES, 2, 0);
    gtk_box_pack_start(GTK_BOX(io),
        sgui_field_new("Input file (plaintext)", ui->seal_in_entry,
                       sgui_browse_button(ui, ui->seal_in_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(io),
        sgui_field_new("Output envelope file", ui->seal_out_entry,
                       sgui_browse_button(ui, ui->seal_out_entry, TRUE, "Save…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(io),
        sgui_field_new("Seal mode", ui->seal_mode_combo, NULL),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), io, FALSE, FALSE, 0);

    /* Passphrase mode card. */
    GtkWidget *seed_card = sgui_card_new("Passphrase mode", "Argon2id → HKDF-SHA512");
    ui->seal_seed_box = seed_card;
    ui->seal_pass_entry = sgui_entry_new("16-256 byte passphrase", TRUE);
    gtk_box_pack_start(GTK_BOX(seed_card),
        sgui_field_new("Passphrase", ui->seal_pass_entry,
                       pass_show_button(ui->seal_pass_entry)),
        FALSE, FALSE, 0);
    GtkWidget *sargon = sgui_row_new(10);
    ui->seal_m_spin = sgui_spin_new(SG2_ARGON_M_MIN_KIB, SG2_ARGON_M_MAX_KIB, 1024, SG2_ARGON_M_DEFAULT_KIB);
    ui->seal_t_spin = sgui_spin_new(1, SG2_ARGON_T_MAX, 1, SG2_ARGON_T_DEFAULT);
    ui->seal_p_spin = sgui_spin_new(1, SG2_ARGON_P_MAX, 1, SG2_ARGON_P_DEFAULT);
    GtkWidget *sf1 = sgui_field_new("Argon2 memory (KiB)", ui->seal_m_spin, NULL);
    GtkWidget *sf2 = sgui_field_new("Argon2 iterations", ui->seal_t_spin, NULL);
    GtkWidget *sf3 = sgui_field_new("Argon2 lanes", ui->seal_p_spin, NULL);
    gtk_widget_set_hexpand(sf1, TRUE);
    gtk_widget_set_hexpand(sf2, TRUE);
    gtk_widget_set_hexpand(sf3, TRUE);
    gtk_box_pack_start(GTK_BOX(sargon), sf1, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(sargon), sf2, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(sargon), sf3, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card), sargon, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card),
        hint_label("The passphrase is used directly in-process and wiped afterwards. Defaults are 64 MiB, 3 iterations, 1 lane.", "dim"),
        FALSE, FALSE, 0);
    finalize_toggle_card(seed_card);
    gtk_box_pack_start(GTK_BOX(body), seed_card, FALSE, FALSE, 0);

    /* Recipient mode card (with optional hybrid signature). */
    GtkWidget *recip_card = sgui_card_new("Recipient mode", "X25519 + ML-KEM-768 hybrid");
    ui->seal_recip_box = recip_card;
    ui->seal_recips_view = sgui_make_text_view(TRUE);
    gtk_box_pack_start(GTK_BOX(recip_card),
        sgui_field_new("Recipient public identities — one path per line (1-16)",
                       sgui_scrolled(ui->seal_recips_view, 96), NULL),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(recip_card),
        hint_label("One path uses recipient mode; two or more use multi-recipient mode (any listed recipient can open).", "dim"),
        FALSE, FALSE, 0);
    ui->seal_sign_check = gtk_check_button_new_with_label(
        "Sign with hybrid Ed25519 + ML-DSA-65 (sender signature)");
    gtk_box_pack_start(GTK_BOX(recip_card), ui->seal_sign_check, FALSE, FALSE, 0);

    GtkWidget *sign_card = sgui_card_new("Sender signature", "requires an ASK2 or ASKE signing key");
    ui->seal_sign_box = sign_card;
    ui->seal_sign_key_entry = sgui_entry_new("path/to/signing.key", FALSE);
    ui->seal_sign_pass_entry = sgui_entry_new("only for an encrypted ASKE key", TRUE);
    gtk_box_pack_start(GTK_BOX(sign_card),
        sgui_field_new("Signing private key", ui->seal_sign_key_entry,
                       sgui_browse_button(ui, ui->seal_sign_key_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(sign_card),
        sgui_field_new("Signing key passphrase", ui->seal_sign_pass_entry, NULL),
        FALSE, FALSE, 0);
    finalize_toggle_card(sign_card);
    gtk_box_pack_start(GTK_BOX(recip_card), sign_card, FALSE, FALSE, 0);
    finalize_toggle_card(recip_card);
    gtk_box_pack_start(GTK_BOX(body), recip_card, FALSE, FALSE, 0);

    GtkWidget *row = sgui_row_new(8);
    GtkWidget *seal_btn = sgui_button_new("Seal", "primary");
    gtk_box_pack_start(GTK_BOX(row), seal_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), row, FALSE, FALSE, 0);

    g_signal_connect(ui->seal_mode_combo, "changed", G_CALLBACK(on_seal_mode_changed), ui);
    g_signal_connect(ui->seal_sign_check, "toggled", G_CALLBACK(on_seal_sign_toggled), ui);
    g_signal_connect(seal_btn, "clicked", G_CALLBACK(on_seal), ui);
    update_seal_visibility(ui);
    return scroll;
}

/* ---------- Open page ------------------------------------------------------ */

static void update_open_visibility(SigilUi *ui) {
    if (!ui->open_mode_combo) return;
    int mode = gtk_combo_box_get_active(GTK_COMBO_BOX(ui->open_mode_combo));
    if (ui->open_seed_box) gtk_widget_set_visible(ui->open_seed_box, mode == 0);
    if (ui->open_key_box) gtk_widget_set_visible(ui->open_key_box, mode == 1);
}

static void on_open_mode_changed(GtkComboBox *combo, gpointer data) {
    (void)combo;
    update_open_visibility((SigilUi *)data);
}

static void on_open(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[280];
    err[0] = 0;
    char *in_path = NULL, *out_path = NULL, *key_path = NULL, *signer_path = NULL;
    sg2_secret_id sec;
    sg2_public_id signer_pub;
    sg2_options opt;
    SgUiOut out = {NULL, NULL, -1};
    int in_fd = -1, rc = -1, retry_legacy = 0;
    uint8_t pass[SG2_PASSPHRASE_MAX];
    size_t pass_len = 0;

    memset(&sec, 0, sizeof sec);
    memset(&signer_pub, 0, sizeof signer_pub);
    memset(pass, 0, sizeof pass);
    sg2_options_init(&opt);

    if (entry_path(ui->open_in_entry, "Choose the envelope file to open.", &in_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->open_out_entry, "Choose an output file for the plaintext.", &out_path, err, sizeof err) != 0) goto cleanup;
    if (sgui_paths_collide(in_path, out_path)) {
        snprintf(err, sizeof err, "The output file must not overwrite the input envelope.");
        goto cleanup;
    }
    int mode = gtk_combo_box_get_active(GTK_COMBO_BOX(ui->open_mode_combo));
    if (mode == 0) {
        if (copy_pass(ui->open_pass_entry, "Passphrase", pass, &pass_len, err, sizeof err) != 0) goto cleanup;
        opt.mode = SG2_MODE_SEED;
        opt.passphrase = pass;
        opt.passphrase_len = pass_len;
    } else if (mode == 1) {
        if (entry_path(ui->open_key_entry, "Choose the recipient private key file.", &key_path, err, sizeof err) != 0) goto cleanup;
        if (sgui_paths_collide(out_path, key_path)) {
            snprintf(err, sizeof err, "The output file must not overwrite the recipient private key.");
            goto cleanup;
        }
        const char *kpass = gtk_entry_get_text(GTK_ENTRY(ui->open_key_pass_entry));
        if (gui_load_secret("recipient private key", key_path, kpass, &sec, err, sizeof err) != 0)
            goto cleanup;
        opt.mode = SG2_MODE_RECIPIENT;
        opt.recipient_sk = &sec;

        signer_path = sgui_entry_text_trimmed(ui->open_signer_entry);
        if (*signer_path) {
            if (sgui_paths_collide(out_path, signer_path)) {
                snprintf(err, sizeof err, "The output file must not overwrite the signer public identity.");
                goto cleanup;
            }
            if (gui_load_public("expected signer public identity", signer_path, &signer_pub, err, sizeof err) != 0)
                goto cleanup;
            gboolean allow_legacy = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui->open_allow_legacy_check));
            opt.expected_signer = signer_pub.ed_pub;
            if (signer_pub.has_mldsa) {
                /* First require the hybrid trailer; with allow-legacy checked we
                 * fall back below to the bare Ed25519 key so legacy trailers are
                 * accepted too (a hybrid trailer succeeds on the first attempt). */
                opt.expected_hybrid_signer = &signer_pub;
                if (allow_legacy) retry_legacy = 1;
            }
        }
    } else {
        snprintf(err, sizeof err, "Choose an open mode.");
        goto cleanup;
    }

    if (sgui_check_output(ui, out_path, "the plaintext", err, sizeof err) != 0) goto cleanup;
    in_fd = open(in_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) {
        snprintf(err, sizeof err, "Cannot open envelope: %s", strerror(errno));
        goto cleanup;
    }
    if (sgui_out_open(&out, out_path, 0600, err, sizeof err) != 0) goto cleanup;
    err[0] = 0;
    if (sg2_open_fd(in_fd, out.fd, &opt, err, sizeof err) != 0) {
        if (retry_legacy && strstr(err, "legacy Ed25519-only trailer refused") != NULL) {
            if (lseek(in_fd, 0, SEEK_SET) != 0 ||
                lseek(out.fd, 0, SEEK_SET) != 0 || ftruncate(out.fd, 0) != 0) {
                snprintf(err, sizeof err, "Cannot rewind input for legacy-signature retry: %s", strerror(errno));
                goto cleanup;
            }
            opt.expected_hybrid_signer = NULL;
            err[0] = 0;
            if (sg2_open_fd(in_fd, out.fd, &opt, err, sizeof err) != 0) {
                if (!err[0]) snprintf(err, sizeof err, "Open failed (I/O error).");
                goto cleanup;
            }
        } else {
            if (!err[0]) snprintf(err, sizeof err, "Open failed (I/O error).");
            goto cleanup;
        }
    }
    if (sgui_out_commit(&out, err, sizeof err) != 0) goto cleanup;
    rc = 0;

cleanup:
    if (out.fd >= 0 || out.tmp_path) sgui_out_abort(&out);
    if (in_fd >= 0) close(in_fd);
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(&sec, sizeof sec);
    sigil_wipe(&signer_pub, sizeof signer_pub);
    if (rc == 0) {
        uint8_t *buf = NULL;
        size_t len = 0;
        uint64_t fsize = 0;
        char perr[160];
        if (sgui_read_prefix(out_path, SGUI_PREVIEW_CAP, &buf, &len, &fsize,
                             perr, sizeof perr) == 0) {
            gboolean is_hex = FALSE;
            char *disp = sgui_display_bytes(buf, len, &is_hex);
            if (fsize > (uint64_t)len) {
                char *note = g_strdup_printf("%s\n\n[preview: first %zu of %llu bytes]",
                                             disp, len, (unsigned long long)fsize);
                g_free(disp);
                disp = note;
            }
            sgui_view_set_text(ui->open_preview, disp, strlen(disp));
            g_free(disp);
            sigil_wipe(buf, len);
            free(buf);
        } else {
            sgui_view_set_text(ui->open_preview, "", 0);
        }
        char msg[260];
        snprintf(msg, sizeof msg, "Opened envelope: wrote %llu bytes to %s.",
                 (unsigned long long)fsize, out_path ? out_path : "?");
        sgui_set_status(ui, msg, 1);
    } else {
        sgui_view_set_text(ui->open_preview, "", 0);
        sgui_set_status(ui, err[0] ? err : "Open failed.", -1);
    }
    g_free(in_path);
    g_free(out_path);
    g_free(key_path);
    g_free(signer_path);
}

GtkWidget *sgui_build_open_page(SigilUi *ui) {
    static const char *const OPEN_MODES[] = {
        "Passphrase (Argon2id seed)", "Recipient private key"
    };
    GtkWidget *scroll = sgui_page_new(
        "03 · OPEN", "Open an envelope",
        "Verify and decrypt a v2 binary envelope. Nothing is released until every chunk and the optional sender signature verify; the plaintext is staged in a temporary file and published atomically.");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *io = sgui_card_new("Input & output", "binary v2 envelope");
    ui->open_in_entry = sgui_entry_new("path/to/message.sg2", FALSE);
    ui->open_out_entry = sgui_entry_new("path/to/plaintext.out", FALSE);
    ui->open_mode_combo = sgui_combo_new(OPEN_MODES, 2, 0);
    gtk_box_pack_start(GTK_BOX(io),
        sgui_field_new("Envelope file", ui->open_in_entry,
                       sgui_browse_button(ui, ui->open_in_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(io),
        sgui_field_new("Output file (plaintext, mode 0600)", ui->open_out_entry,
                       sgui_browse_button(ui, ui->open_out_entry, TRUE, "Save…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(io),
        sgui_field_new("Open mode", ui->open_mode_combo, NULL),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), io, FALSE, FALSE, 0);

    GtkWidget *seed_card = sgui_card_new("Passphrase mode", "seed envelopes only");
    ui->open_seed_box = seed_card;
    ui->open_pass_entry = sgui_entry_new("16-256 byte passphrase", TRUE);
    ui->open_pass_show = pass_show_button(ui->open_pass_entry);
    gtk_box_pack_start(GTK_BOX(seed_card),
        sgui_field_new("Envelope passphrase", ui->open_pass_entry, ui->open_pass_show),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seed_card),
        hint_label("Argon2id parameters are read from the envelope header, so the right passphrase is all you need.", "dim"),
        FALSE, FALSE, 0);
    finalize_toggle_card(seed_card);
    gtk_box_pack_start(GTK_BOX(body), seed_card, FALSE, FALSE, 0);

    GtkWidget *key_card = sgui_card_new("Recipient key", "recipient or multi-recipient envelopes");
    ui->open_key_box = key_card;
    ui->open_key_entry = sgui_entry_new("path/to/private.key", FALSE);
    gtk_box_pack_start(GTK_BOX(key_card),
        sgui_field_new("Recipient private key (ASK1/ASK2/ASKE)", ui->open_key_entry,
                       sgui_browse_button(ui, ui->open_key_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    ui->open_key_pass_entry = sgui_entry_new("only for an encrypted ASKE key", TRUE);
    gtk_box_pack_start(GTK_BOX(key_card),
        sgui_field_new("Key passphrase", ui->open_key_pass_entry, NULL),
        FALSE, FALSE, 0);

    GtkWidget *signer_card = sgui_card_new("Expected sender (optional)", "ASP2/ASP1 public identity");
    ui->open_signer_box = signer_card;
    ui->open_signer_entry = sgui_entry_new("path/to/sender.asp2", FALSE);
    gtk_box_pack_start(GTK_BOX(signer_card),
        sgui_field_new("Signer public identity (required for signed envelopes)", ui->open_signer_entry,
                       sgui_browse_button(ui, ui->open_signer_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    ui->open_allow_legacy_check = gtk_check_button_new_with_label(
        "Allow legacy Ed25519-only signatures for a v2 signer (downgrade risk)");
    gtk_box_pack_start(GTK_BOX(signer_card), ui->open_allow_legacy_check, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(signer_card),
        hint_label("A v2 (ASP2) signer normally requires a hybrid Ed25519 + ML-DSA-65 trailer. Tick the box only to accept an old Ed25519-only trailer from that identity.", "warn"),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(key_card), signer_card, FALSE, FALSE, 0);
    finalize_toggle_card(key_card);
    gtk_box_pack_start(GTK_BOX(body), key_card, FALSE, FALSE, 0);

    GtkWidget *row = sgui_row_new(8);
    GtkWidget *open_btn = sgui_button_new("Open & verify", "primary");
    gtk_box_pack_start(GTK_BOX(row), open_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), row, FALSE, FALSE, 0);

    GtkWidget *prev = sgui_card_new("Plaintext preview", "from the opened output file · first 256 KiB");
    ui->open_preview = sgui_make_text_view(FALSE);
    gtk_box_pack_start(GTK_BOX(prev), sgui_scrolled(ui->open_preview, 150), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(body), prev, TRUE, TRUE, 0);

    g_signal_connect(ui->open_mode_combo, "changed", G_CALLBACK(on_open_mode_changed), ui);
    g_signal_connect(open_btn, "clicked", G_CALLBACK(on_open), ui);
    update_open_visibility(ui);
    return scroll;
}

/* ---------- Sign page ------------------------------------------------------ */

static int hash_file_domain(const char *path, uint8_t digest[64],
                            char *err, size_t err_n) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, err_n, "Cannot open input: %s", strerror(errno));
        return -1;
    }
    sg_sha512_ctx ctx;
    uint8_t buf[8192];
    sg_sha512_init(&ctx);
    sg_sha512_update(&ctx, SG2_SIG_DOMAIN, sizeof(SG2_SIG_DOMAIN) - 1u);
    int rc = 0;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0) {
            if (errno == EINTR) continue;
            snprintf(err, err_n, "Input read failed: %s", strerror(errno));
            rc = -1;
            break;
        }
        if (r == 0) break;
        sg_sha512_update(&ctx, buf, (size_t)r);
    }
    if (rc == 0) sg_sha512_final(&ctx, digest);
    sigil_wipe(buf, sizeof buf);
    close(fd);
    return rc;
}

static void on_sign(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[260];
    err[0] = 0;
    char *in_path = NULL, *out_path = NULL, *key_path = NULL;
    sg2_secret_id sec;
    SgUiOut out = {NULL, NULL, -1};
    uint8_t digest[64];
    uint8_t sigfile[SG2_DETACHED_SIG_SIZE];
    uint8_t pq_rnd[SG_MLDSA65_RND_BYTES];
    uint8_t ed_sig[64], pq_sig[SG_MLDSA65_SIG_BYTES];
    uint8_t pq_pub[SG_MLDSA65_PK_BYTES], ed_pub[32];
    uint8_t sk[SG_MLDSA65_SK_BYTES];
    int rc = -1;

    memset(&sec, 0, sizeof sec);
    memset(digest, 0, sizeof digest);
    memset(sigfile, 0, sizeof sigfile);
    memset(pq_rnd, 0, sizeof pq_rnd);
    memset(ed_sig, 0, sizeof ed_sig);
    memset(pq_sig, 0, sizeof pq_sig);
    memset(pq_pub, 0, sizeof pq_pub);
    memset(ed_pub, 0, sizeof ed_pub);
    memset(sk, 0, sizeof sk);

    if (entry_path(ui->sign_in_entry, "Choose a file to sign.", &in_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->sign_out_entry, "Choose an output signature file.", &out_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->sign_key_entry, "Choose a signing private key.", &key_path, err, sizeof err) != 0) goto cleanup;
    if (sgui_paths_collide(out_path, in_path) || sgui_paths_collide(out_path, key_path)) {
        snprintf(err, sizeof err, "The signature output must not overwrite the input file or signing key.");
        goto cleanup;
    }
    const char *kpass = gtk_entry_get_text(GTK_ENTRY(ui->sign_key_pass_entry));
    if (gui_load_secret("signing key", key_path, kpass, &sec, err, sizeof err) != 0) goto cleanup;
    if (!sec.has_mldsa) {
        snprintf(err, sizeof err, "Legacy ASK1 signing key has no ML-DSA-65 key; hybrid signing requires an ASK2 or ASKE key.");
        goto cleanup;
    }
    if (sgui_check_output(ui, out_path, "the signature file", err, sizeof err) != 0) goto cleanup;
    if (hash_file_domain(in_path, digest, err, sizeof err) != 0) goto cleanup;
    if (sigil_random_bytes(pq_rnd, sizeof pq_rnd) != 0) {
        snprintf(err, sizeof err, "Cannot read the OS random source.");
        goto cleanup;
    }
    if (sg_mldsa65_keygen(pq_pub, sk, sec.mldsa_seed) != 0 ||
        sg_mldsa65_sign(pq_sig, sk, digest, sizeof digest,
                        (const uint8_t *)SG2_SIG_CTX_DETACHED,
                        sizeof(SG2_SIG_CTX_DETACHED) - 1u, pq_rnd) != 0 ||
        sg_ed25519_sign(ed_sig, digest, sizeof digest, sec.ed_seed) != 0) {
        snprintf(err, sizeof err, "Signing failed.");
        goto cleanup;
    }
    sg_ed25519_public_key(ed_pub, sec.ed_seed);
    sigfile[0] = (uint8_t)SG2_DETACHED_SIG_MAGIC0;
    sigfile[1] = (uint8_t)SG2_DETACHED_SIG_MAGIC1;
    sigfile[2] = (uint8_t)SG2_DETACHED_SIG_MAGIC2;
    sigfile[3] = (uint8_t)SG2_DETACHED_SIG_MAGIC3;
    sigfile[SG2_SIG_OFF_VERSION] = 2u;
    sigfile[SG2_SIG_OFF_ALG] = (uint8_t)SG2_SIG_ALG_HYBRID;
    memcpy(sigfile + SG2_SIG_OFF_ED_PUB, ed_pub, 32);
    memcpy(sigfile + SG2_SIG_OFF_PQ_PUB, pq_pub, SG_MLDSA65_PK_BYTES);
    memcpy(sigfile + SG2_SIG_OFF_ED_SIG, ed_sig, 64);
    memcpy(sigfile + SG2_SIG_OFF_PQ_SIG, pq_sig, SG_MLDSA65_SIG_BYTES);

    if (sgui_out_open(&out, out_path, 0644, err, sizeof err) != 0) goto cleanup;
    if (sgui_write_all(out.fd, sigfile, SG2_DETACHED_SIG_SIZE) != 0) {
        snprintf(err, sizeof err, "Cannot write signature: %s", strerror(errno));
        goto cleanup;
    }
    if (sgui_out_commit(&out, err, sizeof err) != 0) goto cleanup;
    rc = 0;

cleanup:
    if (out.fd >= 0 || out.tmp_path) sgui_out_abort(&out);
    sigil_wipe(&sec, sizeof sec);
    sigil_wipe(digest, sizeof digest);
    sigil_wipe(sigfile, sizeof sigfile);
    sigil_wipe(pq_rnd, sizeof pq_rnd);
    sigil_wipe(ed_sig, sizeof ed_sig);
    sigil_wipe(pq_sig, sizeof pq_sig);
    sigil_wipe(pq_pub, sizeof pq_pub);
    sigil_wipe(ed_pub, sizeof ed_pub);
    sigil_wipe(sk, sizeof sk);
    if (rc == 0) {
        char msg[260];
        snprintf(msg, sizeof msg,
                 "Signed %s with hybrid Ed25519 + ML-DSA-65; detached signature (%u bytes) written to %s.",
                 in_path ? in_path : "?", (unsigned)SG2_DETACHED_SIG_SIZE,
                 out_path ? out_path : "?");
        sgui_set_status(ui, msg, 1);
    } else {
        sgui_set_status(ui, err[0] ? err : "Signing failed.", -1);
    }
    g_free(in_path);
    g_free(out_path);
    g_free(key_path);
}

GtkWidget *sgui_build_sign_page(SigilUi *ui) {
    GtkWidget *scroll = sgui_page_new(
        "04 · SIGN", "Detached signature",
        "Create a detached hybrid Ed25519 + ML-DSA-65 signature over a file. Requires an ASK2 or ASKE signing key; legacy ASK1 keys have no ML-DSA-65 key and are refused.");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *card = sgui_card_new("Sign a file", "hybrid · 5363-byte signature");
    ui->sign_in_entry = sgui_entry_new("path/to/document.bin", FALSE);
    ui->sign_out_entry = sgui_entry_new("path/to/document.sig", FALSE);
    ui->sign_key_entry = sgui_entry_new("path/to/signing.key", FALSE);
    ui->sign_key_pass_entry = sgui_entry_new("only for an encrypted ASKE key", TRUE);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("File to sign", ui->sign_in_entry,
                       sgui_browse_button(ui, ui->sign_in_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("Output signature file", ui->sign_out_entry,
                       sgui_browse_button(ui, ui->sign_out_entry, TRUE, "Save…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("Signing private key (ASK2 or ASKE)", ui->sign_key_entry,
                       sgui_browse_button(ui, ui->sign_key_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("Signing key passphrase", ui->sign_key_pass_entry, NULL),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card),
        hint_label("The signature covers SHA-512(\"ATLAS-SIGIL-V2-SIGN\" || file). ML-DSA-65 signing is hedged with fresh OS randomness.", "dim"),
        FALSE, FALSE, 0);
    GtkWidget *row = sgui_row_new(8);
    GtkWidget *sign_btn = sgui_button_new("Sign file", "primary");
    gtk_box_pack_start(GTK_BOX(row), sign_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), card, FALSE, FALSE, 0);

    g_signal_connect(sign_btn, "clicked", G_CALLBACK(on_sign), ui);
    return scroll;
}

/* ---------- Verify page ---------------------------------------------------- */

static void on_verify(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[280];
    err[0] = 0;
    char *in_path = NULL, *sig_path = NULL, *pub_path = NULL;
    sg2_public_id pub;
    uint8_t sigfile[SG2_DETACHED_SIG_SIZE];
    uint8_t digest[64];
    size_t sig_len = 0;
    int rc = -1, legacy = 0;

    memset(&pub, 0, sizeof pub);
    memset(sigfile, 0, sizeof sigfile);
    memset(digest, 0, sizeof digest);

    if (entry_path(ui->verify_in_entry, "Choose the file whose signature you want to verify.", &in_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->verify_sig_entry, "Choose the detached signature file.", &sig_path, err, sizeof err) != 0) goto cleanup;
    if (entry_path(ui->verify_pub_entry, "Choose the signer public identity file.", &pub_path, err, sizeof err) != 0) goto cleanup;
    if (gui_load_public("public key", pub_path, &pub, err, sizeof err) != 0) goto cleanup;
    if (sgui_read_small_file("signature file", sig_path, sigfile, sizeof sigfile,
                             &sig_len, err, sizeof err) != 0) goto cleanup;
    if (sig_len < 6 ||
        sigfile[0] != (uint8_t)SG2_DETACHED_SIG_MAGIC0 ||
        sigfile[1] != (uint8_t)SG2_DETACHED_SIG_MAGIC1 ||
        sigfile[2] != (uint8_t)SG2_DETACHED_SIG_MAGIC2 ||
        sigfile[3] != (uint8_t)SG2_DETACHED_SIG_MAGIC3) {
        snprintf(err, sizeof err, "Malformed signature file.");
        goto cleanup;
    }
    if (sig_len == SG2_DETACHED_SIG_V1_SIZE &&
        sigfile[SG2_SIG_OFF_VERSION] == 1u &&
        sigfile[SG2_SIG_OFF_ALG] == (uint8_t)SG2_SIG_ALG_ED25519) {
        legacy = 1;
        if (pub.has_mldsa &&
            !gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui->verify_allow_legacy_check))) {
            snprintf(err, sizeof err,
                     "Legacy Ed25519-only signature refused for a v2 public identity (downgrade protection). Tick the allow-legacy box to accept it.");
            goto cleanup;
        }
        if (sg_ct_equal(sigfile + SG2_SIG_OFF_ED_PUB, pub.ed_pub, 32) != 0) {
            snprintf(err, sizeof err, "Signature was made by a different key.");
            goto cleanup;
        }
    } else if (sig_len == SG2_DETACHED_SIG_SIZE &&
               sigfile[SG2_SIG_OFF_VERSION] == 2u &&
               sigfile[SG2_SIG_OFF_ALG] == (uint8_t)SG2_SIG_ALG_HYBRID) {
        if (!pub.has_mldsa) {
            snprintf(err, sizeof err,
                     "Hybrid signature requires a v2 public identity (ASP2 with ML-DSA-65).");
            goto cleanup;
        }
        if (sg_ct_equal(sigfile + SG2_SIG_OFF_ED_PUB, pub.ed_pub, 32) != 0 ||
            sg_ct_equal(sigfile + SG2_SIG_OFF_PQ_PUB, pub.mldsa_pk,
                        SG_MLDSA65_PK_BYTES) != 0) {
            snprintf(err, sizeof err, "Signature was made by a different key.");
            goto cleanup;
        }
    } else {
        snprintf(err, sizeof err, "Malformed signature file.");
        goto cleanup;
    }
    if (hash_file_domain(in_path, digest, err, sizeof err) != 0) goto cleanup;
    int valid = 0;
    if (legacy) {
        valid = sg_ed25519_verify(sigfile + SG2_SIG_OFF_V1_SIG, digest,
                                  sizeof digest, pub.ed_pub) == 1;
    } else {
        int ve = sg_ed25519_verify(sigfile + SG2_SIG_OFF_ED_SIG, digest,
                                   sizeof digest, pub.ed_pub);
        int vp = sg_mldsa65_verify(pub.mldsa_pk, digest, sizeof digest,
                                   sigfile + SG2_SIG_OFF_PQ_SIG,
                                   (const uint8_t *)SG2_SIG_CTX_DETACHED,
                                   sizeof(SG2_SIG_CTX_DETACHED) - 1u);
        valid = (ve == 1 && vp == 1);
    }
    GString *s = g_string_new("");
    if (valid) {
        g_string_append(s, "VALID\n");
        g_string_append_printf(s, "signature: %s\n",
                               legacy ? "legacy Ed25519-only (explicitly allowed)"
                                      : "hybrid Ed25519 + ML-DSA-65");
        g_string_append_printf(s, "file: %s\nsignature file: %s\npublic identity: %s\n",
                               in_path, sig_path, pub_path);
        if (pub.has_mldsa && legacy) {
            g_string_append(s, "warning: accepted a legacy Ed25519-only signature for a v2 identity\n");
        }
        sgui_view_set_text(ui->verify_result, s->str, s->len);
        sgui_set_status(ui, "Signature valid.", 1);
        rc = 0;
    } else {
        g_string_append_printf(s, "INVALID\nsignature invalid\nfile: %s\nsignature file: %s\npublic identity: %s\n",
                               in_path, sig_path, pub_path);
        sgui_view_set_text(ui->verify_result, s->str, s->len);
        snprintf(err, sizeof err, "Signature invalid.");
        rc = -1;
    }
    g_string_free(s, TRUE);

cleanup:
    if (rc != 0) {
        if (err[0] && strcmp(err, "Signature invalid.") != 0) {
            GString *es = g_string_new("ERROR\n");
            g_string_append_printf(es, "%s\n", err);
            sgui_view_set_text(ui->verify_result, es->str, es->len);
            g_string_free(es, TRUE);
        }
        sgui_set_status(ui, err[0] ? err : "Verification failed.", -1);
    }
    sigil_wipe(&pub, sizeof pub);
    sigil_wipe(sigfile, sizeof sigfile);
    sigil_wipe(digest, sizeof digest);
    g_free(in_path);
    g_free(sig_path);
    g_free(pub_path);
}

GtkWidget *sgui_build_verify_page(SigilUi *ui) {
    GtkWidget *scroll = sgui_page_new(
        "05 · VERIFY", "Verify a signature",
        "Check a detached signature against a public identity and a file. A v2 (ASP2) identity requires a hybrid Ed25519 + ML-DSA-65 signature unless legacy acceptance is explicitly enabled.");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *card = sgui_card_new("Signature check", "detached · local only");
    ui->verify_in_entry = sgui_entry_new("path/to/document.bin", FALSE);
    ui->verify_sig_entry = sgui_entry_new("path/to/document.sig", FALSE);
    ui->verify_pub_entry = sgui_entry_new("path/to/signer.asp2", FALSE);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("File", ui->verify_in_entry,
                       sgui_browse_button(ui, ui->verify_in_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("Detached signature file", ui->verify_sig_entry,
                       sgui_browse_button(ui, ui->verify_sig_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("Signer public identity (ASP1/ASP2)", ui->verify_pub_entry,
                       sgui_browse_button(ui, ui->verify_pub_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    ui->verify_allow_legacy_check = gtk_check_button_new_with_label(
        "Allow legacy Ed25519-only signatures for a v2 identity (downgrade risk)");
    gtk_box_pack_start(GTK_BOX(card), ui->verify_allow_legacy_check, FALSE, FALSE, 0);
    GtkWidget *row = sgui_row_new(8);
    GtkWidget *verify_btn = sgui_button_new("Verify", "primary");
    gtk_box_pack_start(GTK_BOX(row), verify_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), card, FALSE, FALSE, 0);

    GtkWidget *res = sgui_card_new("Result", "VALID / INVALID / ERROR");
    ui->verify_result = sgui_make_text_view(FALSE);
    gtk_box_pack_start(GTK_BOX(res), sgui_scrolled(ui->verify_result, 160), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(body), res, TRUE, TRUE, 0);

    g_signal_connect(verify_btn, "clicked", G_CALLBACK(on_verify), ui);
    return scroll;
}

/* ---------- Inspect page --------------------------------------------------- */

static int inspect_fill(int fd, uint8_t *buf, size_t need, size_t *have) {
    while (*have < need) {
        ssize_t r = read(fd, buf + *have, need - *have);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        *have += (size_t)r;
    }
    return 0;
}

static void on_inspect(GtkButton *btn, gpointer data) {
    (void)btn;
    SigilUi *ui = (SigilUi *)data;
    char err[240];
    err[0] = 0;
    char *path = sgui_entry_text_trimmed(ui->inspect_in_entry);
    uint8_t hdr[SG2_MAX_HDR_SIZE];
    size_t have = 0, hdr_len = 0;
    unsigned recipients = 0;
    const char *mode_name = NULL;
    uint64_t fsize = 0;
    int fd = -1, ok = 0;

    if (!*path) {
        sgui_set_status(ui, "Choose an envelope file to inspect.", -1);
        g_free(path);
        return;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, sizeof err, "Cannot open envelope: %s", strerror(errno));
        goto cleanup;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size >= 0) fsize = (uint64_t)st.st_size;
    if (inspect_fill(fd, hdr, SG2_FIXED_HDR_SIZE, &have) != 0) {
        snprintf(err, sizeof err, "Input read failed: %s", strerror(errno));
        goto cleanup;
    }
    if (have < SG2_FIXED_HDR_SIZE) {
        snprintf(err, sizeof err, "Truncated v2 header.");
        goto cleanup;
    }
    if (hdr[0] != 'A' || hdr[1] != 'S') {
        snprintf(err, sizeof err, "Not a v2 envelope.");
        goto cleanup;
    }
    if (hdr[2] != SG2_VERSION) {
        snprintf(err, sizeof err, "Unsupported envelope version (legacy v0/v0.1? use the Legacy page).");
        goto cleanup;
    }
    if (hdr[3] != SG2_SUITE_XCHACHA_POLY1305) {
        snprintf(err, sizeof err, "Unsupported v2 suite.");
        goto cleanup;
    }
    if (hdr[4] == SG2_MODE_SEED) {
        mode_name = "seed";
        hdr_len = SG2_SEED_HDR_SIZE;
    } else if (hdr[4] == SG2_MODE_RECIPIENT) {
        mode_name = "recipient";
        hdr_len = SG2_RECIPIENT_HDR_SIZE;
        recipients = 1;
    } else if (hdr[4] == SG2_MODE_MULTI) {
        mode_name = "multi";
        if (inspect_fill(fd, hdr, SG2_MULTI_PREFIX_SIZE, &have) != 0) {
            snprintf(err, sizeof err, "Input read failed: %s", strerror(errno));
            goto cleanup;
        }
        if (have < SG2_MULTI_PREFIX_SIZE) {
            snprintf(err, sizeof err, "Truncated v2 header.");
            goto cleanup;
        }
        uint32_t n = le32_at(hdr + SG2_FIXED_HDR_SIZE);
        if (n < 1u || n > SG2_MULTI_MAX_RECIPIENTS) {
            snprintf(err, sizeof err, "Invalid multi-recipient count in header.");
            goto cleanup;
        }
        recipients = (unsigned)n;
        hdr_len = SG2_MULTI_HDR_SIZE(n);
    } else {
        snprintf(err, sizeof err, "Unsupported v2 mode.");
        goto cleanup;
    }
    if ((hdr[5] & (uint8_t)~SG2_FLAG_SIGNED) != 0) {
        snprintf(err, sizeof err, "Unsupported v2 flags.");
        goto cleanup;
    }
    if ((hdr[5] & SG2_FLAG_SIGNED) && hdr[4] == SG2_MODE_SEED) {
        snprintf(err, sizeof err, "Signed flag invalid in seed mode.");
        goto cleanup;
    }
    if (le32_at(hdr + 6) != SG2_CHUNK_SIZE || le32_at(hdr + 10) != 0u) {
        snprintf(err, sizeof err, "Invalid v2 header (chunk size/reserved).");
        goto cleanup;
    }
    if (inspect_fill(fd, hdr, hdr_len, &have) != 0) {
        snprintf(err, sizeof err, "Input read failed: %s", strerror(errno));
        goto cleanup;
    }
    if (have < hdr_len) {
        snprintf(err, sizeof err, "Truncated v2 header.");
        goto cleanup;
    }

    {
        GString *s = g_string_new("");
        g_string_append(s, "envelope: v2 (format 0x02, supported)\n");
        g_string_append_printf(s, "magic: \"AS\" (ok)\nsuite: 0x%02x (XChaCha20-Poly1305)\n",
                               (unsigned)hdr[3]);
        g_string_append_printf(s, "mode: 0x%02x (%s)\n", (unsigned)hdr[4], mode_name);
        g_string_append_printf(s, "flags: 0x%02x (signed=%s)\n", (unsigned)hdr[5],
                               (hdr[5] & SG2_FLAG_SIGNED) ? "yes" : "no");
        if (recipients != 0) g_string_append_printf(s, "recipients: %u\n", recipients);
        else g_string_append(s, "recipients: 0 (seed mode)\n");
        g_string_append_printf(s, "chunk size: %u bytes (1 MiB)\nreserved: %u\nheader bytes: %zu\nfile size: %llu bytes\n",
                               (unsigned)SG2_CHUNK_SIZE, (unsigned)le32_at(hdr + 10),
                               hdr_len, (unsigned long long)fsize);
        if (fsize >= (uint64_t)hdr_len) {
            g_string_append_printf(s, "bytes after header: %llu\n",
                                   (unsigned long long)(fsize - (uint64_t)hdr_len));
        }
        g_string_append(s, "\nnote: header metadata only; the payload and any signature are NOT authenticated by inspect.\n");
        sgui_view_set_text(ui->inspect_view, s->str, s->len);
        g_string_free(s, TRUE);
    }
    ok = 1;

cleanup:
    if (fd >= 0) close(fd);
    if (ok) {
        sgui_set_status(ui, "Envelope header inspected (metadata only; not authenticated).", 1);
    } else {
        sgui_view_set_text(ui->inspect_view, "", 0);
        sgui_set_status(ui, err[0] ? err : "Inspect failed.", -1);
    }
    g_free(path);
}

GtkWidget *sgui_build_inspect_page(SigilUi *ui) {
    GtkWidget *scroll = sgui_page_new(
        "07 · INSPECT", "Inspect envelope",
        "Read v2 header metadata without decrypting or verifying anything. This reports what the header claims; it is not an authenticity check.");
    GtkWidget *body = sgui_page_body(scroll);

    GtkWidget *card = sgui_card_new("Envelope header", "metadata only · no decryption");
    ui->inspect_in_entry = sgui_entry_new("path/to/message.sg2", FALSE);
    gtk_box_pack_start(GTK_BOX(card),
        sgui_field_new("Envelope file", ui->inspect_in_entry,
                       sgui_browse_button(ui, ui->inspect_in_entry, FALSE, "Open…")),
        FALSE, FALSE, 0);
    GtkWidget *row = sgui_row_new(8);
    GtkWidget *inspect_btn = sgui_button_new("Inspect", "primary");
    gtk_box_pack_start(GTK_BOX(row), inspect_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), card, FALSE, FALSE, 0);

    GtkWidget *report = sgui_card_new("Header report", "v2 formats only");
    ui->inspect_view = sgui_make_text_view(FALSE);
    gtk_box_pack_start(GTK_BOX(report), sgui_scrolled(ui->inspect_view, 240), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(body), report, TRUE, TRUE, 0);

    g_signal_connect(inspect_btn, "clicked", G_CALLBACK(on_inspect), ui);
    return scroll;
}
