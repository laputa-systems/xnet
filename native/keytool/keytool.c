/* xnet-keytool CLI contract (docs/n2-n3-implementation.md):
 * wg-keygen | wg-public <private_key_file> | ed-keygen |
 * ed-public <seed_file> | ed-sign <seed_file> <message_file>.
 * Secret files are O_NOFOLLOW regular files of at most 128 bytes holding one
 * base64 line with an optional trailing newline; secrets never appear in argv.
 * OpenSSL Ed25519/X25519 and libcrypto CSPRNG only.
 */
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KEY_BYTES 32
#define SIG_BYTES 64
#define B64_KEY_CHARS 44
#define B64_SIG_CHARS 88
#define SECRET_FILE_MAX_BYTES 128
#define MESSAGE_MAX_BYTES (16u * 1024u * 1024u)

static const char base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int base64_encode(const unsigned char *input, size_t length, char *output,
                         size_t capacity) {
    size_t needed = ((length + 2) / 3) * 4;
    if (needed + 1 > capacity) return -1;
    size_t in = 0;
    size_t out = 0;
    while (in + 3 <= length) {
        uint32_t value = ((uint32_t)input[in] << 16) | ((uint32_t)input[in + 1] << 8)
                       | (uint32_t)input[in + 2];
        output[out++] = base64_alphabet[(value >> 18) & 63];
        output[out++] = base64_alphabet[(value >> 12) & 63];
        output[out++] = base64_alphabet[(value >> 6) & 63];
        output[out++] = base64_alphabet[value & 63];
        in += 3;
    }
    if (length - in == 1) {
        uint32_t value = (uint32_t)input[in] << 16;
        output[out++] = base64_alphabet[(value >> 18) & 63];
        output[out++] = base64_alphabet[(value >> 12) & 63];
        output[out++] = '=';
        output[out++] = '=';
    } else if (length - in == 2) {
        uint32_t value = ((uint32_t)input[in] << 16) | ((uint32_t)input[in + 1] << 8);
        output[out++] = base64_alphabet[(value >> 18) & 63];
        output[out++] = base64_alphabet[(value >> 12) & 63];
        output[out++] = base64_alphabet[(value >> 6) & 63];
        output[out++] = '=';
    }
    output[out] = '\0';
    return (int)out;
}

static int base64_value(char character) {
    if (character >= 'A' && character <= 'Z') return character - 'A';
    if (character >= 'a' && character <= 'z') return character - 'a' + 26;
    if (character >= '0' && character <= '9') return character - '0' + 52;
    if (character == '+') return 62;
    if (character == '/') return 63;
    return -1;
}

static int base64_decode(const char *text, unsigned char *output, size_t capacity,
                         size_t *output_length) {
    size_t length = strlen(text);
    if (length == 0 || length % 4 != 0) return -1;
    size_t out = 0;
    for (size_t index = 0; index < length; index += 4) {
        int a = base64_value(text[index]);
        int b = base64_value(text[index + 1]);
        int c = text[index + 2] == '=' ? -2 : base64_value(text[index + 2]);
        int d = text[index + 3] == '=' ? -2 : base64_value(text[index + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        if (c == -2 && d != -2) return -1;
        if ((c == -2 || d == -2) && index + 4 != length) return -1;
        if (c == -2 && (b & 15) != 0) return -1;
        if (d == -2 && c >= 0 && (c & 3) != 0) return -1;
        uint32_t value = ((uint32_t)a << 18) | ((uint32_t)b << 12);
        if (c >= 0) value |= (uint32_t)c << 6;
        if (d >= 0) value |= (uint32_t)d;
        size_t produced = c == -2 ? 1 : (d == -2 ? 2 : 3);
        if (out + produced > capacity) return -1;
        output[out++] = (unsigned char)(value >> 16);
        if (produced >= 2) output[out++] = (unsigned char)(value >> 8);
        if (produced == 3) output[out++] = (unsigned char)value;
    }
    *output_length = out;
    return 0;
}

static int random_bytes(unsigned char *buffer, size_t length) {
    return RAND_bytes(buffer, (int)length) == 1 ? 0 : -1;
}

static int x25519_public(const unsigned char private_key[KEY_BYTES],
                         unsigned char public_key[KEY_BYTES]) {
    EVP_PKEY *key =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, private_key, KEY_BYTES);
    if (!key) return -1;
    size_t length = KEY_BYTES;
    int ok = EVP_PKEY_get_raw_public_key(key, public_key, &length) == 1
          && length == KEY_BYTES;
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}

static int ed25519_public(const unsigned char seed[KEY_BYTES],
                          unsigned char public_key[KEY_BYTES]) {
    EVP_PKEY *key =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, KEY_BYTES);
    if (!key) return -1;
    size_t length = KEY_BYTES;
    int ok = EVP_PKEY_get_raw_public_key(key, public_key, &length) == 1
          && length == KEY_BYTES;
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}

static int ed25519_sign(const unsigned char seed[KEY_BYTES], const unsigned char *message,
                        size_t message_length, unsigned char signature[SIG_BYTES]) {
    EVP_PKEY *key =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, KEY_BYTES);
    if (!key) return -1;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (!context) {
        EVP_PKEY_free(key);
        return -1;
    }
    size_t signature_length = SIG_BYTES;
    int ok = EVP_DigestSignInit(context, NULL, NULL, NULL, key) == 1
          && EVP_DigestSign(context, signature, &signature_length, message,
                            message_length)
                 == 1
          && signature_length == SIG_BYTES;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}

static int decode_key(const char *text, unsigned char key[KEY_BYTES]) {
    if (strlen(text) != B64_KEY_CHARS) return -1;
    size_t length = 0;
    unsigned char decoded[B64_KEY_CHARS];
    int ok = base64_decode(text, decoded, sizeof(decoded), &length) == 0
          && length == KEY_BYTES;
    if (ok) memcpy(key, decoded, KEY_BYTES);
    OPENSSL_cleanse(decoded, sizeof(decoded));
    return ok ? 0 : -1;
}

static int looks_like_key_text(const char *value) {
    unsigned char probe[KEY_BYTES];
    size_t length = 0;
    int match = strlen(value) == B64_KEY_CHARS
             && base64_decode(value, probe, sizeof(probe), &length) == 0
             && length == KEY_BYTES;
    OPENSSL_cleanse(probe, sizeof(probe));
    return match;
}

static void print_key(const char *name, const unsigned char key[KEY_BYTES]) {
    char encoded[B64_KEY_CHARS + 1];
    if (base64_encode(key, KEY_BYTES, encoded, sizeof(encoded)) >= 0) {
        printf("%s=%s\n", name, encoded);
    }
    OPENSSL_cleanse(encoded, sizeof(encoded));
}

static int read_secret_file(const char *path, char text[SECRET_FILE_MAX_BYTES + 1],
                            size_t *text_length) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "xnet-keytool: cannot open secret file\n");
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0
        || (unsigned long long)info.st_size > SECRET_FILE_MAX_BYTES) {
        fprintf(stderr, "xnet-keytool: secret file must be a regular file of 1..%d bytes\n",
                SECRET_FILE_MAX_BYTES);
        close(fd);
        return -1;
    }
    size_t received = 0;
    for (;;) {
        if (received >= SECRET_FILE_MAX_BYTES) {
            unsigned char probe;
            ssize_t extra = read(fd, &probe, 1);
            if (extra < 0 && errno == EINTR) continue;
            if (extra != 0) {
                fprintf(stderr, "xnet-keytool: secret file is too large\n");
                OPENSSL_cleanse(text, received);
                close(fd);
                return -1;
            }
            break;
        }
        ssize_t step = read(fd, text + received, SECRET_FILE_MAX_BYTES - received);
        if (step < 0 && errno == EINTR) continue;
        if (step < 0) {
            fprintf(stderr, "xnet-keytool: cannot read secret file\n");
            OPENSSL_cleanse(text, received);
            close(fd);
            return -1;
        }
        if (step == 0) break;
        received += (size_t)step;
    }
    close(fd);
    if (received == 0) {
        fprintf(stderr, "xnet-keytool: secret file is empty\n");
        return -1;
    }
    for (size_t index = 0; index < received; index++) {
        if (text[index] == '\0') {
            fprintf(stderr, "xnet-keytool: secret file contains NUL\n");
            OPENSSL_cleanse(text, received);
            return -1;
        }
    }
    if (text[received - 1] == '\n') received--;
    text[received] = '\0';
    *text_length = received;
    return 0;
}

static int load_key_file(const char *path, unsigned char key[KEY_BYTES],
                         const char *label) {
    char text[SECRET_FILE_MAX_BYTES + 1];
    size_t length = 0;
    if (read_secret_file(path, text, &length) != 0) {
        OPENSSL_cleanse(text, sizeof(text));
        return -1;
    }
    int ok = decode_key(text, key) == 0;
    OPENSSL_cleanse(text, sizeof(text));
    if (!ok) {
        fprintf(stderr, "xnet-keytool: invalid 32-byte base64 %s\n", label);
        return -1;
    }
    return 0;
}

static int read_message(const char *path, unsigned char **buffer, size_t *length) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "xnet-keytool: cannot open message file: %s\n", strerror(errno));
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) != 0) {
        fprintf(stderr, "xnet-keytool: cannot stat message file: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(info.st_mode) || info.st_size < 0
        || (unsigned long long)info.st_size > MESSAGE_MAX_BYTES) {
        fprintf(stderr, "xnet-keytool: message file must be a bounded regular file\n");
        close(fd);
        return -1;
    }
    size_t expected = (size_t)info.st_size;
    unsigned char *data = malloc(expected ? expected : 1);
    if (!data) {
        fprintf(stderr, "xnet-keytool: out of memory\n");
        close(fd);
        return -1;
    }
    size_t received = 0;
    while (received < expected) {
        ssize_t step = read(fd, data + received, expected - received);
        if (step < 0 && errno == EINTR) continue;
        if (step <= 0) {
            fprintf(stderr, "xnet-keytool: short read on message file\n");
            OPENSSL_cleanse(data, received);
            free(data);
            close(fd);
            return -1;
        }
        received += (size_t)step;
    }
    unsigned char probe;
    ssize_t extra = read(fd, &probe, 1);
    if (extra < 0 && errno == EINTR) extra = read(fd, &probe, 1);
    if (extra != 0) {
        fprintf(stderr, "xnet-keytool: message file changed while reading\n");
        OPENSSL_cleanse(data, received);
        free(data);
        close(fd);
        return -1;
    }
    close(fd);
    *buffer = data;
    *length = expected;
    return 0;
}

static void usage(void) {
    fprintf(stderr,
            "usage: xnet-keytool wg-keygen\n"
            "       xnet-keytool wg-public <private_key_file>\n"
            "       xnet-keytool ed-keygen\n"
            "       xnet-keytool ed-public <seed_file>\n"
            "       xnet-keytool ed-sign <seed_file> <message_file>\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const char *command = argv[1];
    unsigned char private_key[KEY_BYTES];
    unsigned char public_key[KEY_BYTES];
    unsigned char signature[SIG_BYTES];
    memset(private_key, 0, sizeof(private_key));
    memset(public_key, 0, sizeof(public_key));
    memset(signature, 0, sizeof(signature));
    int status = 0;

    if (strcmp(command, "wg-keygen") == 0) {
        if (argc != 2) {
            usage();
            status = 2;
        } else if (random_bytes(private_key, KEY_BYTES) != 0) {
            fprintf(stderr, "xnet-keytool: key generation failed\n");
            status = 1;
        } else {
            private_key[0] &= 248;
            private_key[31] = (unsigned char)((private_key[31] & 127) | 64);
            if (x25519_public(private_key, public_key) != 0) {
                fprintf(stderr, "xnet-keytool: key derivation failed\n");
                status = 1;
            } else {
                print_key("wg_private", private_key);
                print_key("wg_public", public_key);
            }
        }
    } else if (strcmp(command, "wg-public") == 0) {
        if (argc != 3) {
            usage();
            status = 2;
        } else if (looks_like_key_text(argv[2])) {
            fprintf(stderr, "xnet-keytool: secrets must be passed in a file, not an argument\n");
            usage();
            status = 2;
        } else if (load_key_file(argv[2], private_key, "key") != 0) {
            status = 1;
        } else if (x25519_public(private_key, public_key) != 0) {
            fprintf(stderr, "xnet-keytool: public key derivation failed\n");
            status = 1;
        } else {
            print_key("wg_public", public_key);
        }
    } else if (strcmp(command, "ed-keygen") == 0) {
        if (argc != 2) {
            usage();
            status = 2;
        } else if (random_bytes(private_key, KEY_BYTES) != 0
                   || ed25519_public(private_key, public_key) != 0) {
            fprintf(stderr, "xnet-keytool: key generation failed\n");
            status = 1;
        } else {
            print_key("ed_seed", private_key);
            print_key("ed_public", public_key);
        }
    } else if (strcmp(command, "ed-public") == 0) {
        if (argc != 3) {
            usage();
            status = 2;
        } else if (looks_like_key_text(argv[2])) {
            fprintf(stderr, "xnet-keytool: secrets must be passed in a file, not an argument\n");
            usage();
            status = 2;
        } else if (load_key_file(argv[2], private_key, "seed") != 0) {
            status = 1;
        } else if (ed25519_public(private_key, public_key) != 0) {
            fprintf(stderr, "xnet-keytool: public key derivation failed\n");
            status = 1;
        } else {
            print_key("ed_public", public_key);
        }
    } else if (strcmp(command, "ed-sign") == 0) {
        if (argc != 4) {
            usage();
            status = 2;
        } else if (looks_like_key_text(argv[2])) {
            fprintf(stderr, "xnet-keytool: secrets must be passed in a file, not an argument\n");
            usage();
            status = 2;
        } else if (load_key_file(argv[2], private_key, "seed") != 0) {
            status = 1;
        } else {
            unsigned char *message = NULL;
            size_t message_length = 0;
            if (read_message(argv[3], &message, &message_length) != 0) {
                status = 1;
            } else {
                if (ed25519_sign(private_key, message, message_length, signature) != 0) {
                    fprintf(stderr, "xnet-keytool: signing failed\n");
                    status = 1;
                } else {
                    char encoded[B64_SIG_CHARS + 1];
                    if (base64_encode(signature, SIG_BYTES, encoded, sizeof(encoded)) < 0) {
                        fprintf(stderr, "xnet-keytool: signature encoding failed\n");
                        status = 1;
                    } else {
                        printf("signature=%s\n", encoded);
                    }
                    OPENSSL_cleanse(encoded, sizeof(encoded));
                }
                OPENSSL_cleanse(message, message_length);
                free(message);
            }
        }
    } else {
        usage();
        status = 2;
    }
    OPENSSL_cleanse(private_key, sizeof(private_key));
    OPENSSL_cleanse(public_key, sizeof(public_key));
    OPENSSL_cleanse(signature, sizeof(signature));
    return status;
}
