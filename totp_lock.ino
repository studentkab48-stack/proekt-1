/*
 * ============================================================================
 *  TOTP-ЗАМОК (двухфакторный кодовый замок) — Arduino Uno / ATmega328P, SimulIDE
 *  Команда 13 ПК: Агаев Тимур, Осипов Владимир, Ярулин Тимко, Баскакин Тимофей
 * ============================================================================
 *  Замок открывается 6-значным кодом из Google Authenticator / Яндекс Ключа.
 *  SHA-1 (FIPS 180-4), HMAC-SHA1 (RFC 2104), усечение HOTP (RFC 4226) и TOTP
 *  (RFC 6238) написаны вручную, без сторонних библиотек. Штатные библиотеки
 *  Arduino используются только для железа: Wire (I2C), EEPROM, Servo.
 *
 *  ПОДКЛЮЧЕНИЕ (Arduino Uno)
 *    KeyPad 4x4  строки R1..R4 -> D4, D5, D6, D7
 *                столбцы C1..C4 -> A0, A1, A2, A3   (внутренняя подтяжка)
 *    DS1307      SDA -> A4, SCL -> A5   (адрес 0x68)
 *    LCD AIP31068 (I2C, 16x2) SDA -> A4, SCL -> A5   (адрес 0x3E, см. LCD_ADDR)
 *    Servo       сигнал -> D9           (0° = закрыто, 90° = открыто)
 *    LED зелёный -> D10 (через резистор), открыт
 *    LED красный -> D11 (через резистор), ошибка / блокировка / нет секрета
 *    Audio       -> D3
 *    Serial Terminal -> RX/TX (D0/D1), 9600 бод
 *    На шине I2C нужны подтяжки SDA/SCL к +5 В (4.7 кОм), если в схеме их нет.
 *
 *  КЛАВИАТУРА
 *    0-9 ввод кода   # подтвердить   * стереть символ   C сбросить ввод
 *    A   меню настройки (по мастер-коду)   D закрыть открытый замок
 *    6 цифр + #  -> TOTP-код        8 цифр + #  -> аварийный мастер-код
 *    Мастер-код по умолчанию 12345678 — смените через меню (A -> код -> 1).
 *
 *  КОМАНДЫ UART (регистр не важен)
 *    HELP | SELFTEST | STATUS | TIME
 *    SET TIME <unix>        например  SET TIME 1781600000
 *    SECRET <base32>        например  SECRET JBSWY3DPEHPK3PXP
 * ============================================================================
 */

#include <Arduino.h>
#include <Wire.h>
#include <EEPROM.h>
#include <Servo.h>
#include <string.h>
#include <stdint.h>
#include <avr/pgmspace.h>

/* ----------------------------- Подключение ------------------------------- */
#define PIN_SERVO      9
#define PIN_LED_GREEN  10
#define PIN_LED_RED    11
#define PIN_AUDIO      3
static const uint8_t ROW_PINS[4] = {4, 5, 6, 7};
static const uint8_t COL_PINS[4] = {A0, A1, A2, A3};
static const char KEYMAP[4][4] = {
  {'1', '2', '3', 'A'},
  {'4', '5', '6', 'B'},
  {'7', '8', '9', 'C'},
  {'*', '0', '#', 'D'}
};
#define LCD_ADDR 0x3E
#define RTC_ADDR 0x68

/* ------------------------------ Параметры -------------------------------- */
#define TOTP_STEP         30UL      // шаг TOTP, секунд
#define TOTP_DIGITS       6         // длина кода
#define TOTP_WINDOW       1         // допуск ±1 шаг
#define MASTER_LEN        8         // длина мастер-кода
#define SECRET_MIN        10        // байт (80 бит), минимум для секрета
#define SECRET_MAX        40        // байт, максимум для секрета
#define MAX_FAILS         5         // неверных попыток до блокировки
#define BLOCK_BASE_SEC    300UL     // первая блокировка: 5 минут
#define BLOCK_MAX_LEVEL   7         // предел удвоения: 300 * 2^6 = 5 ч 20 мин
#define OPEN_TIME_MS      5000UL    // сколько замок остаётся открытым
#define INPUT_TIMEOUT_MS  20000UL   // сброс недописанного кода
#define SETUP_TIMEOUT_MS  30000UL   // выход из меню при бездействии
#define MSG_TIME_MS       1500UL    // время показа сообщения на LCD
#define SERVO_CLOSED      0
#define SERVO_OPENED      90
#define CFG_MAGIC         0x7A31
#define LINE_MAX          96        // длина строки команды UART
static const char DEFAULT_MASTER[MASTER_LEN + 1] = "12345678";

/* ================================ Типы ================================== */
// ===== CORE TYPES BEGIN =====
typedef struct {
  uint32_t h[5];      // состояние H0..H4
  uint8_t  buf[64];   // текущий блок 512 бит
  uint8_t  len;       // заполнено байт в buf
  uint32_t total;     // всего байт сообщения
} Sha1Ctx;

typedef struct {
  uint16_t year;
  uint8_t mon, day, hour, min, sec;
} DateTime;
// ===== CORE TYPES END =====

enum LockMode : uint8_t { NO_SECRET, LOCKED, ENTERING, OPEN, BLOCKED, SETUP };
enum SetupStep : uint8_t { SS_AUTH, SS_MENU, SS_NEW1, SS_NEW2, SS_DEL_CONFIRM };

// Всё, что хранится в EEPROM (EEPROM.put пишет только изменившиеся байты)
struct Config {
  uint16_t magic;
  char     master[MASTER_LEN];   // аварийный мастер-код (ASCII-цифры)
  uint8_t  secretLen;            // 0 = секрета нет
  uint8_t  secret[SECRET_MAX];   // декодированный из Base32 секрет
  uint32_t lastCounter;          // последний использованный шаг TOTP (защита от повтора)
  uint8_t  failCount;            // неверных попыток подряд
  uint8_t  blockLevel;           // сколько раз подряд была блокировка
  uint32_t blockUntil;           // конец блокировки (Unix-время), 0 = нет
};

struct Note { uint16_t freq; uint16_t ms; };   // freq = 0 — пауза, ms = 0 — конец

/* ===================== КРИПТОГРАФИЯ И ВРЕМЯ (чистый Си) ================== */
// ===== CORE BEGIN =====
static uint32_t rol32(uint32_t x, uint8_t n) { return (x << n) | (x >> (32 - n)); }

static void sha1_init(Sha1Ctx *s) {
  s->h[0] = 0x67452301UL;
  s->h[1] = 0xEFCDAB89UL;
  s->h[2] = 0x98BADCFEUL;
  s->h[3] = 0x10325476UL;
  s->h[4] = 0xC3D2E1F0UL;
  s->len = 0;
  s->total = 0;
}

/* Обработка одного 64-байтного блока. Расписание W хранится в кольцевом
   буфере из 16 слов вместо 80: экономит 256 байт ОЗУ на ATmega328P. */
static void sha1_block(Sha1Ctx *s) {
  uint32_t w[16];
  uint32_t a, b, c, d, e, f, k, t;
  uint8_t i;
  for (i = 0; i < 16; i++) {
    const uint8_t *p = s->buf + 4 * i;
    w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
  }
  a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4];
  for (i = 0; i < 80; i++) {
    if (i >= 16) {   // W[t] = ROTL1(W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16])
      w[i & 15] = rol32(w[(i + 13) & 15] ^ w[(i + 8) & 15] ^
                        w[(i + 2) & 15] ^ w[i & 15], 1);
    }
    if (i < 20)      { f = (b & c) | (~b & d);           k = 0x5A827999UL; }
    else if (i < 40) { f = b ^ c ^ d;                    k = 0x6ED9EBA1UL; }
    else if (i < 60) { f = (b & c) | (b & d) | (c & d);  k = 0x8F1BBCDCUL; }
    else             { f = b ^ c ^ d;                    k = 0xCA62C1D6UL; }
    t = rol32(a, 5) + f + e + k + w[i & 15];
    e = d; d = c; c = rol32(b, 30); b = a; a = t;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}

static void sha1_update(Sha1Ctx *s, const uint8_t *data, uint16_t n) {
  while (n--) {
    s->buf[s->len++] = *data++;
    s->total++;
    if (s->len == 64) { sha1_block(s); s->len = 0; }
  }
}

static void sha1_final(Sha1Ctx *s, uint8_t out[20]) {
  uint32_t bitsLo = s->total << 3, bitsHi = s->total >> 29;
  uint8_t i;
  s->buf[s->len++] = 0x80;                       // бит «1» после сообщения
  if (s->len > 56) {                             // длина не помещается — ещё блок
    while (s->len < 64) s->buf[s->len++] = 0;
    sha1_block(s);
    s->len = 0;
  }
  while (s->len < 56) s->buf[s->len++] = 0;
  for (i = 0; i < 4; i++) {                      // 64-битная длина в битах, big-endian
    s->buf[56 + i] = (uint8_t)(bitsHi >> (24 - 8 * i));
    s->buf[60 + i] = (uint8_t)(bitsLo >> (24 - 8 * i));
  }
  sha1_block(s);
  for (i = 0; i < 20; i++) out[i] = (uint8_t)(s->h[i >> 2] >> (24 - 8 * (i & 3)));
  memset(s, 0, sizeof(*s));
}

static void sha1(const uint8_t *data, uint16_t n, uint8_t out[20]) {
  Sha1Ctx s;
  sha1_init(&s);
  sha1_update(&s, data, n);
  sha1_final(&s, out);
}

/* HMAC(K, m) = H((K0 ^ opad) || H((K0 ^ ipad) || m)), RFC 2104 */
static void hmac_sha1(const uint8_t *key, uint16_t keyLen,
                      const uint8_t *msg, uint16_t msgLen, uint8_t out[20]) {
  uint8_t k0[64];
  uint8_t inner[20];
  Sha1Ctx s;
  uint8_t i;
  memset(k0, 0, sizeof(k0));
  if (keyLen > 64) sha1(key, keyLen, k0);       // длинный ключ сначала хешируется
  else memcpy(k0, key, keyLen);
  for (i = 0; i < 64; i++) k0[i] ^= 0x36;       // ipad
  sha1_init(&s);
  sha1_update(&s, k0, 64);
  sha1_update(&s, msg, msgLen);
  sha1_final(&s, inner);
  for (i = 0; i < 64; i++) k0[i] ^= 0x36 ^ 0x5C; // ipad -> opad
  sha1_init(&s);
  sha1_update(&s, k0, 64);
  sha1_update(&s, inner, 20);
  sha1_final(&s, out);
  memset(k0, 0, sizeof(k0));
  memset(inner, 0, sizeof(inner));
}

/* HOTP(K, C) с динамическим усечением (RFC 4226, п. 5.3).
   TOTP = HOTP(K, floor(UnixTime / 30)) (RFC 6238). */
static uint32_t hotp(const uint8_t *key, uint16_t keyLen, uint32_t counter, uint8_t digits) {
  uint8_t msg[8];
  uint8_t h[20];
  uint8_t off;
  uint32_t bin, mod = 1;
  msg[0] = msg[1] = msg[2] = msg[3] = 0;        // старшие 32 бита счётчика
  msg[4] = (uint8_t)(counter >> 24);
  msg[5] = (uint8_t)(counter >> 16);
  msg[6] = (uint8_t)(counter >> 8);
  msg[7] = (uint8_t)counter;
  hmac_sha1(key, keyLen, msg, 8, h);
  off = h[19] & 0x0F;                           // смещение — младшие 4 бита последнего байта
  bin = ((uint32_t)(h[off] & 0x7F) << 24) | ((uint32_t)h[off + 1] << 16) |
        ((uint32_t)h[off + 2] << 8) | (uint32_t)h[off + 3];
  while (digits--) mod *= 10;
  memset(h, 0, sizeof(h));
  return bin % mod;
}

/* Base32 (RFC 4648). Пробелы, '-' и '=' пропускаются, регистр не важен.
   Возвращает число байт, -1 при недопустимом символе, -2 если не влезает. */
static int16_t base32_decode(const char *src, uint8_t *out, uint8_t maxLen) {
  uint16_t buffer = 0;
  uint8_t bits = 0, v;
  int16_t n = 0;
  char ch;
  while ((ch = *src++) != 0) {
    if (ch == ' ' || ch == '-' || ch == '=') continue;
    if (ch >= 'a' && ch <= 'z') ch -= 32;
    if (ch >= 'A' && ch <= 'Z') v = (uint8_t)(ch - 'A');
    else if (ch >= '2' && ch <= '7') v = (uint8_t)(ch - '2' + 26);
    else return -1;
    buffer = (uint16_t)((buffer << 5) | v);
    bits += 5;
    if (bits >= 8) {
      if (n >= maxLen) return -2;
      bits -= 8;
      out[n++] = (uint8_t)(buffer >> bits);
      buffer &= (uint16_t)((1u << bits) - 1);
    }
  }
  return n;
}

/* Перевод дата <-> Unix-время (алгоритм days_from_civil, H. Hinnant) */
static int32_t days_from_civil(int32_t y, uint8_t m, uint8_t d) {
  int32_t era;
  uint32_t yoe, doy, doe;
  y -= (m <= 2);
  era = (y >= 0 ? y : y - 399) / 400;
  yoe = (uint32_t)(y - era * 400);
  doy = (153UL * (uint32_t)(m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
  doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097L + (int32_t)doe - 719468L;
}

static uint32_t dt_to_unix(const DateTime *t) {
  return (uint32_t)days_from_civil(t->year, t->mon, t->day) * 86400UL +
         (uint32_t)t->hour * 3600UL + (uint32_t)t->min * 60UL + t->sec;
}

static void unix_to_dt(uint32_t ts, DateTime *t) {
  uint32_t days = ts / 86400UL, rem = ts % 86400UL;
  int32_t z, era, y;
  uint32_t doe, yoe, doy, mp;
  t->hour = (uint8_t)(rem / 3600UL);
  t->min  = (uint8_t)((rem % 3600UL) / 60UL);
  t->sec  = (uint8_t)(rem % 60UL);
  z = (int32_t)days + 719468L;
  era = z / 146097L;
  doe = (uint32_t)(z - era * 146097L);
  yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  y = (int32_t)yoe + era * 400;
  doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  mp = (5 * doy + 2) / 153;
  t->day = (uint8_t)(doy - (153 * mp + 2) / 5 + 1);
  t->mon = (uint8_t)(mp < 10 ? mp + 3 : mp - 9);
  t->year = (uint16_t)(y + (t->mon <= 2));
}

/* Сравнение без раннего выхода: время не зависит от места расхождения */
static uint8_t ct_equal(const uint8_t *a, const uint8_t *b, uint8_t n) {
  uint8_t diff = 0;
  while (n--) diff |= (uint8_t)(*a++ ^ *b++);
  return diff == 0;
}
// ===== CORE END =====

/* ============================ Глобальные данные ========================== */
Servo servo;
Config cfg;
LockMode mode = NO_SECRET;
SetupStep sstep = SS_AUTH;

char inBuf[MASTER_LEN + 1];        // набранные цифры
uint8_t inLen = 0;
char newMaster[MASTER_LEN];

uint32_t nowUnix = 0;              // текущее UTC-время из DS1307
bool rtcOk = false;

unsigned long lastKeyMs = 0, openUntilMs = 0, redFlashUntilMs = 0, msgUntilMs = 0;
unsigned long lastRtcMs = 0, lastLcdMs = 0, lastScanMs = 0, lastRxMs = 0;
char msgText[17];
char lcdShown[2][17];

char line[LINE_MAX];
uint8_t lineLen = 0;
bool lineOverflow = false;

// Звуки: проигрываются конечным автоматом в loop(), без delay()
const Note SND_KEY[]   PROGMEM = {{2000, 30}, {0, 0}};
const Note SND_OK[]    PROGMEM = {{1000, 120}, {1500, 120}, {2000, 220}, {0, 0}};
const Note SND_FAIL[]  PROGMEM = {{300, 450}, {0, 0}};
const Note SND_CLOSE[] PROGMEM = {{1500, 80}, {0, 40}, {1000, 120}, {0, 0}};
const Note SND_ALARM[] PROGMEM = {{900, 250}, {450, 250}, {900, 250}, {450, 250},
                                  {900, 250}, {450, 400}, {0, 0}};
const Note *sndPtr = NULL;
unsigned long sndNextMs = 0;

const char MN0[] PROGMEM = "NO_SECRET";
const char MN1[] PROGMEM = "LOCKED";
const char MN2[] PROGMEM = "ENTERING";
const char MN3[] PROGMEM = "OPEN";
const char MN4[] PROGMEM = "BLOCKED";
const char MN5[] PROGMEM = "SETUP";
const char *const MODE_NAMES[] PROGMEM = {MN0, MN1, MN2, MN3, MN4, MN5};

/* ================================ EEPROM ================================ */
void saveCfg() { EEPROM.put(0, cfg); }

void loadCfg() {
  EEPROM.get(0, cfg);
  if (cfg.magic != CFG_MAGIC || cfg.secretLen > SECRET_MAX ||
      cfg.blockLevel > BLOCK_MAX_LEVEL) {
    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = CFG_MAGIC;
    memcpy(cfg.master, DEFAULT_MASTER, MASTER_LEN);
    saveCfg();
    Serial.println(F("[boot] EEPROM initialised: no secret, default master code"));
  }
}

/* ================================ Журнал ================================ */
void printDateTime(uint32_t ts) {
  DateTime t;
  char b[24];
  unix_to_dt(ts, &t);
  snprintf_P(b, sizeof(b), PSTR("%04u-%02u-%02u %02u:%02u:%02u"),
             t.year, t.mon, t.day, t.hour, t.min, t.sec);
  Serial.print(b);
}

void logStart() {
  Serial.print('[');
  if (rtcOk) printDateTime(nowUnix);
  else { Serial.print(F("t+")); Serial.print(millis() / 1000UL); Serial.print('s'); }
  Serial.print(F("] "));
}

void logLine(const __FlashStringHelper *s) { logStart(); Serial.println(s); }

void printMode(LockMode m) {
  char b[12];
  strcpy_P(b, (PGM_P)pgm_read_word(&MODE_NAMES[m]));
  Serial.print(b);
}

/* ============================ Звук, LED, LCD ============================ */
void playSound(const Note *s) { sndPtr = s; sndNextMs = millis(); }

void soundTask() {
  Note n;
  if (!sndPtr || (long)(millis() - sndNextMs) < 0) return;
  memcpy_P(&n, sndPtr, sizeof(n));
  if (n.ms == 0) { noTone(PIN_AUDIO); sndPtr = NULL; return; }
  if (n.freq) tone(PIN_AUDIO, n.freq); else noTone(PIN_AUDIO);
  sndNextMs = millis() + n.ms;
  sndPtr++;
}

void updateLeds() {
  unsigned long ms = millis();
  bool red = false;
  if (mode == BLOCKED) red = (ms / 250) & 1;          // мигает
  else if (mode == NO_SECRET) red = true;              // горит постоянно
  if ((long)(redFlashUntilMs - ms) > 0) red = true;    // вспышка при ошибке
  digitalWrite(PIN_LED_RED, red ? HIGH : LOW);
  digitalWrite(PIN_LED_GREEN, mode == OPEN ? HIGH : LOW);
}

void showMsgP(PGM_P s) {
  strncpy_P(msgText, s, 16);
  msgText[16] = 0;
  msgUntilMs = millis() + MSG_TIME_MS;
}

// AIP31068: управляющий байт 0x80 — команда, 0x40 — поток данных
void lcdCmd(uint8_t c) {
  Wire.beginTransmission(LCD_ADDR);
  Wire.write((uint8_t)0x80);
  Wire.write(c);
  Wire.endTransmission();
  delayMicroseconds(50);
}

void lcdInit() {
  delay(50);
  lcdCmd(0x38);            // 8 бит, 2 строки, 5x8
  lcdCmd(0x0C);            // дисплей вкл, курсор выкл
  lcdCmd(0x01);            // очистка
  delay(2);
  lcdCmd(0x06);            // автоинкремент адреса
  memset(lcdShown, 0xFF, sizeof(lcdShown));
}

// Пишет строку только если она изменилась — нет мерцания и лишнего трафика I2C
void lcdPrintLine(uint8_t row, const char *s) {
  char padded[17];
  uint8_t i;
  for (i = 0; i < 16 && s[i]; i++) padded[i] = s[i];
  for (; i < 16; i++) padded[i] = ' ';
  padded[16] = 0;
  if (memcmp(padded, lcdShown[row], 16) == 0) return;
  memcpy(lcdShown[row], padded, 17);
  lcdCmd(row ? 0xC0 : 0x80);
  Wire.beginTransmission(LCD_ADDR);
  Wire.write((uint8_t)0x40);
  for (i = 0; i < 16; i++) Wire.write((uint8_t)padded[i]);
  Wire.endTransmission();
}

// "Code: ****__" — цифры не показываются, только звёздочки
void starsLine(char *out, PGM_P prefix, uint8_t width) {
  uint8_t p, i, w;
  strcpy_P(out, prefix);
  p = strlen(out);
  w = inLen > width ? MASTER_LEN : width;
  for (i = 0; i < w && p < 16; i++) out[p++] = i < inLen ? '*' : '_';
  out[p] = 0;
}

void renderLcd() {
  char l1[17], l2[17];
  if (rtcOk) {
    DateTime t;
    uint8_t left = (uint8_t)(TOTP_STEP - nowUnix % TOTP_STEP);   // до смены кода
    unix_to_dt(nowUnix, &t);
    snprintf_P(l1, sizeof(l1), PSTR("%02u:%02u:%02u UTC %2us"), t.hour, t.min, t.sec, left);
  } else {
    strcpy_P(l1, PSTR("RTC ERROR"));
  }

  if ((long)(msgUntilMs - millis()) > 0) {
    strcpy(l2, msgText);
  } else {
    switch (mode) {
      case NO_SECRET: strcpy_P(l2, PSTR("No secret! UART")); break;
      case LOCKED:    strcpy_P(l2, PSTR("Code + #  A:menu")); break;
      case ENTERING:  starsLine(l2, PSTR("Code: "), TOTP_DIGITS); break;
      case OPEN: {
        long left = (long)(openUntilMs - millis());
        snprintf_P(l2, sizeof(l2), PSTR("OPEN  closing %us"),
                   (unsigned)(left > 0 ? left / 1000 + 1 : 0));
        break;
      }
      case BLOCKED: {
        uint32_t left = (rtcOk && cfg.blockUntil > nowUnix) ? cfg.blockUntil - nowUnix : 0;
        snprintf_P(l2, sizeof(l2), PSTR("BLOCKED %3lu:%02u"),
                   (unsigned long)(left / 60), (unsigned)(left % 60));
        break;
      }
      case SETUP:
        switch (sstep) {
          case SS_AUTH: starsLine(l2, PSTR("Master: "), MASTER_LEN); break;
          case SS_MENU: strcpy_P(l2, PSTR("1:Mst 2:Del *:X")); break;
          case SS_NEW1: starsLine(l2, PSTR("New: "), MASTER_LEN); break;
          case SS_NEW2: starsLine(l2, PSTR("Repeat: "), MASTER_LEN); break;
          default:      strcpy_P(l2, PSTR("Del secret? #/*")); break;
        }
        break;
      default: l2[0] = 0;
    }
  }
  lcdPrintLine(0, l1);
  lcdPrintLine(1, l2);
}

/* ================================ DS1307 ================================ */
static uint8_t bcd2bin(uint8_t v) { return (uint8_t)((v >> 4) * 10 + (v & 0x0F)); }
static uint8_t bin2bcd(uint8_t v) { return (uint8_t)(((v / 10) << 4) | (v % 10)); }

bool rtcReadRegs(uint8_t *r) {
  uint8_t i;
  Wire.beginTransmission(RTC_ADDR);
  Wire.write((uint8_t)0);
  if (Wire.endTransmission() != 0) return false;
  if (Wire.requestFrom((uint8_t)RTC_ADDR, (uint8_t)7) != 7) return false;
  for (i = 0; i < 7; i++) r[i] = Wire.read();
  return true;
}

bool rtcRead(uint32_t *out) {
  uint8_t r[7];
  DateTime t;
  if (!rtcReadRegs(r)) return false;
  t.sec = bcd2bin(r[0] & 0x7F);
  t.min = bcd2bin(r[1] & 0x7F);
  if (r[2] & 0x40) {                          // 12-часовой режим
    uint8_t h = bcd2bin(r[2] & 0x1F) % 12;
    t.hour = (r[2] & 0x20) ? h + 12 : h;
  } else {
    t.hour = bcd2bin(r[2] & 0x3F);
  }
  t.day  = bcd2bin(r[4] & 0x3F);
  t.mon  = bcd2bin(r[5] & 0x1F);
  t.year = 2000 + bcd2bin(r[6]);
  if (t.sec > 59 || t.min > 59 || t.hour > 23 || t.day < 1 || t.day > 31 ||
      t.mon < 1 || t.mon > 12) return false;
  *out = dt_to_unix(&t);
  return true;
}

bool rtcWrite(uint32_t ts) {
  DateTime t;
  unix_to_dt(ts, &t);
  Wire.beginTransmission(RTC_ADDR);
  Wire.write((uint8_t)0);
  Wire.write(bin2bcd(t.sec) & 0x7F);                       // CH = 0: часы идут
  Wire.write(bin2bcd(t.min));
  Wire.write(bin2bcd(t.hour));                             // 24-часовой режим
  Wire.write((uint8_t)((ts / 86400UL + 4) % 7 + 1));       // день недели 1..7 (1 = вс)
  Wire.write(bin2bcd(t.day));
  Wire.write(bin2bcd(t.mon));
  Wire.write(bin2bcd((uint8_t)(t.year - 2000)));
  return Wire.endTransmission() == 0;
}

void rtcInit() {
  uint8_t r[7];
  if (rtcReadRegs(r) && (r[0] & 0x80)) {      // бит CH: генератор остановлен
    Wire.beginTransmission(RTC_ADDR);
    Wire.write((uint8_t)0);
    Wire.write((uint8_t)(r[0] & 0x7F));
    Wire.endTransmission();
    Serial.println(F("[boot] DS1307 was halted, started. Use SET TIME <unix>"));
  }
}

void updateClock() {
  uint32_t t;
  if (rtcRead(&t)) {
    nowUnix = t;
    if (!rtcOk) { rtcOk = true; logLine(F("RTC OK")); }
  } else if (rtcOk) {
    rtcOk = false;
    logLine(F("RTC read error"));
  }
}

/* =============================== Клавиатура ============================= */
// Активная строка тянется к GND, остальные в высокоимпедансном состоянии
char scanKeypadRaw() {
  uint8_t r, c;
  char key = 0;
  for (r = 0; r < 4 && !key; r++) {
    pinMode(ROW_PINS[r], OUTPUT);
    digitalWrite(ROW_PINS[r], LOW);
    delayMicroseconds(10);
    for (c = 0; c < 4; c++) {
      if (digitalRead(COL_PINS[c]) == LOW) { key = KEYMAP[r][c]; break; }
    }
    pinMode(ROW_PINS[r], INPUT);
  }
  return key;
}

// Антидребезг: клавиша засчитывается, если стабильна 3 опроса подряд (30 мс)
char keypadTask() {
  static char lastRaw = 0, reported = 0;
  static uint8_t stable = 0;
  char raw = scanKeypadRaw();
  if (raw == lastRaw) { if (stable < 255) stable++; }
  else { lastRaw = raw; stable = 0; }
  if (stable == 3 && raw != reported) {
    reported = raw;
    return raw;                   // 0 при отпускании не возвращается как событие
  }
  return 0;
}

/* ============================== Логика замка ============================ */
LockMode idleMode() { return cfg.secretLen ? LOCKED : NO_SECRET; }

void clearInput() { inLen = 0; memset(inBuf, 0, sizeof(inBuf)); }

void setMode(LockMode m) {
  if (m != mode) {
    logStart();
    Serial.print(F("MODE "));
    printMode(mode);
    Serial.print(F(" -> "));
    printMode(m);
    Serial.println();
  }
  mode = m;
  clearInput();
  lastKeyMs = millis();
  if (m == OPEN) {
    servo.write(SERVO_OPENED);
    openUntilMs = millis() + OPEN_TIME_MS;
  } else {
    servo.write(SERVO_CLOSED);
  }
  updateLeds();
}

void addDigit(char k) {
  if (inLen < MASTER_LEN) { inBuf[inLen++] = k; inBuf[inLen] = 0; }
}

uint32_t parseDigits(const char *s, uint8_t n) {
  uint32_t v = 0;
  while (n--) v = v * 10 + (uint8_t)(*s++ - '0');
  return v;
}

void startBlock() {
  uint32_t dur;
  if (cfg.blockLevel < BLOCK_MAX_LEVEL) cfg.blockLevel++;
  dur = BLOCK_BASE_SEC << (cfg.blockLevel - 1);    // 5, 10, 20, 40 ... минут
  cfg.blockUntil = nowUnix + dur;
  cfg.failCount = 0;
  saveCfg();
  logStart();
  Serial.print(F("BLOCKED for "));
  Serial.print(dur);
  Serial.print(F(" s (block #"));
  Serial.print(cfg.blockLevel);
  Serial.println(')');
  playSound(SND_ALARM);
  setMode(BLOCKED);
}

void checkBlockEnd() {
  uint32_t maxDur;
  if (!rtcOk) return;
  maxDur = BLOCK_BASE_SEC << (cfg.blockLevel ? cfg.blockLevel - 1 : 0);
  if (cfg.blockUntil > nowUnix + maxDur) {        // часы перевели назад
    cfg.blockUntil = nowUnix + maxDur;
    saveCfg();
  }
  if (nowUnix >= cfg.blockUntil) {
    cfg.blockUntil = 0;
    saveCfg();
    logLine(F("UNBLOCKED"));
    setMode(idleMode());
  }
}

void registerSuccess(const __FlashStringHelper *how) {
  cfg.failCount = 0;
  cfg.blockLevel = 0;                             // удвоение сбрасывается после успеха
  saveCfg();
  logStart();
  Serial.print(F("ATTEMPT "));
  Serial.print(how);
  Serial.println(F(": OK -> OPEN"));
  playSound(SND_OK);
  setMode(OPEN);
}

void registerFail(const __FlashStringHelper *how, const __FlashStringHelper *reason) {
  cfg.failCount++;
  logStart();
  Serial.print(F("ATTEMPT "));
  Serial.print(how);
  Serial.print(F(": FAIL ("));
  Serial.print(reason);
  Serial.print(F("), fails "));
  Serial.print(cfg.failCount);
  Serial.print('/');
  Serial.println(MAX_FAILS);
  redFlashUntilMs = millis() + 400;
  if (cfg.failCount >= MAX_FAILS) { startBlock(); return; }
  saveCfg();
  snprintf_P(msgText, sizeof(msgText), PSTR("Wrong! %u left"),
             (unsigned)(MAX_FAILS - cfg.failCount));
  msgUntilMs = millis() + MSG_TIME_MS;
  playSound(SND_FAIL);
  setMode(idleMode());
}

void checkTotp() {
  uint32_t entered, T, c, code, matched = 0;
  int8_t d, matchedOfs = 0;
  bool found = false, replay = false;

  if (!rtcOk) {
    logLine(F("ATTEMPT TOTP: rejected, RTC error (not counted)"));
    showMsgP(PSTR("Clock error!"));
    playSound(SND_FAIL);
    setMode(idleMode());
    return;
  }
  entered = parseDigits(inBuf, TOTP_DIGITS);
  clearInput();
  T = nowUnix / TOTP_STEP;
  // Проверяем все три окна (T-1, T, T+1) всегда, без раннего выхода
  for (d = -TOTP_WINDOW; d <= TOTP_WINDOW; d++) {
    if (d < 0 && T < (uint32_t)(-d)) continue;
    c = T + d;
    code = hotp(cfg.secret, cfg.secretLen, c, TOTP_DIGITS);
    if (code == entered) {
      if (c <= cfg.lastCounter) replay = true;   // этот шаг уже использован
      else if (!found) { found = true; matched = c; matchedOfs = d; }
    }
  }
  code = 0;
  entered = 0;

  if (found) {
    cfg.lastCounter = matched;                   // все коды до этого шага больше не примутся
    logStart();
    Serial.print(F("TOTP accepted, clock offset "));
    if (matchedOfs > 0) Serial.print('+');
    Serial.print(matchedOfs);
    Serial.println(F(" step"));
    registerSuccess(F("TOTP"));
  } else if (replay) {
    registerFail(F("TOTP"), F("code already used"));
  } else {
    registerFail(F("TOTP"), F("wrong code"));
  }
}

void checkMaster() {
  bool ok = ct_equal((const uint8_t *)inBuf, (const uint8_t *)cfg.master, MASTER_LEN);
  clearInput();
  if (ok) registerSuccess(F("MASTER"));
  else registerFail(F("MASTER"), F("wrong master code"));
}

void submitEntry() {
  if (inLen == TOTP_DIGITS) checkTotp();
  else if (inLen == MASTER_LEN) checkMaster();
  else { showMsgP(PSTR("Need 6 or 8 dig")); playSound(SND_FAIL); }
}

void closeLock(const __FlashStringHelper *why) {
  logStart();
  Serial.print(F("LOCK closed ("));
  Serial.print(why);
  Serial.println(')');
  playSound(SND_CLOSE);
  setMode(idleMode());
}

/* ---------------------------- Меню настройки ---------------------------- */
void setupStep(SetupStep s) { sstep = s; clearInput(); }

void enterSetup() {
  setMode(SETUP);
  setupStep(SS_AUTH);
  logLine(F("SETUP: master code requested"));
}

void leaveSetup() {
  logLine(F("SETUP: exit"));
  setMode(idleMode());
}

void handleSetupKey(char k, bool digit) {
  switch (sstep) {
    case SS_AUTH:
    case SS_NEW1:
    case SS_NEW2:
      if (digit) { addDigit(k); return; }
      if (k == '*') {
        if (inLen) { inBuf[--inLen] = 0; return; }
        if (sstep == SS_AUTH) leaveSetup(); else setupStep(SS_MENU);
        return;
      }
      if (k != '#') return;
      if (inLen != MASTER_LEN) { showMsgP(PSTR("Need 8 digits")); playSound(SND_FAIL); return; }

      if (sstep == SS_AUTH) {
        if (ct_equal((const uint8_t *)inBuf, (const uint8_t *)cfg.master, MASTER_LEN)) {
          cfg.failCount = 0;
          saveCfg();
          logLine(F("SETUP: login OK"));
          playSound(SND_OK);
          setupStep(SS_MENU);
        } else {
          clearInput();
          registerFail(F("SETUP"), F("wrong master code"));
        }
      } else if (sstep == SS_NEW1) {
        memcpy(newMaster, inBuf, MASTER_LEN);
        setupStep(SS_NEW2);
      } else {
        if (memcmp(newMaster, inBuf, MASTER_LEN) == 0) {
          memcpy(cfg.master, newMaster, MASTER_LEN);
          saveCfg();
          logLine(F("SETUP: master code changed"));
          showMsgP(PSTR("Master changed"));
          playSound(SND_OK);
          setupStep(SS_MENU);
        } else {
          showMsgP(PSTR("Mismatch, again"));
          playSound(SND_FAIL);
          setupStep(SS_NEW1);
        }
        memset(newMaster, 0, sizeof(newMaster));
      }
      return;

    case SS_MENU:
      if (k == '1') setupStep(SS_NEW1);
      else if (k == '2') { if (cfg.secretLen) setupStep(SS_DEL_CONFIRM); else showMsgP(PSTR("No secret")); }
      else if (k == '*' || k == 'D') leaveSetup();
      return;

    case SS_DEL_CONFIRM:
      if (k == '#') {
        memset(cfg.secret, 0, sizeof(cfg.secret));
        cfg.secretLen = 0;
        cfg.lastCounter = 0;
        saveCfg();
        logLine(F("SETUP: secret deleted"));
        playSound(SND_CLOSE);
        setMode(NO_SECRET);
      } else if (k == '*') {
        setupStep(SS_MENU);
      }
      return;
  }
}

void handleKey(char k) {
  bool digit = (k >= '0' && k <= '9');
  lastKeyMs = millis();
  if (mode == BLOCKED) {                // в блокировке клавиатура не работает
    showMsgP(PSTR("Blocked! Wait"));
    playSound(SND_FAIL);
    return;
  }
  playSound(SND_KEY);
  switch (mode) {
    case NO_SECRET:
      if (k == 'A') enterSetup(); else showMsgP(PSTR("Need SECRET cmd"));
      break;
    case LOCKED:
      if (digit) { setMode(ENTERING); addDigit(k); }
      else if (k == 'A') enterSetup();
      break;
    case ENTERING:
      if (digit) addDigit(k);
      else if (k == '*') { if (inLen) inBuf[--inLen] = 0; if (!inLen) setMode(LOCKED); }
      else if (k == 'C') setMode(LOCKED);
      else if (k == '#') submitEntry();
      break;
    case OPEN:
      if (k == 'D' || k == '#') closeLock(F("by key"));
      break;
    case SETUP:
      handleSetupKey(k, digit);
      break;
    default:
      break;
  }
}

/* ================================ Команды UART =========================== */
void printHex(const uint8_t *d, uint8_t n, char *out) {
  static const char HEX_DIGITS[] PROGMEM = "0123456789abcdef";
  uint8_t i;
  for (i = 0; i < n; i++) {
    out[2 * i]     = pgm_read_byte(&HEX_DIGITS[d[i] >> 4]);
    out[2 * i + 1] = pgm_read_byte(&HEX_DIGITS[d[i] & 15]);
  }
  out[2 * n] = 0;
}

bool stHex(const __FlashStringHelper *name, const uint8_t *d, uint8_t n, PGM_P expect) {
  char hex[41];
  bool ok;
  printHex(d, n, hex);
  ok = strcmp_P(hex, expect) == 0;
  Serial.print(F("  "));
  Serial.print(name);
  Serial.print(F(" = "));
  Serial.print(hex);
  Serial.println(ok ? F("  PASS") : F("  FAIL"));
  return ok;
}

bool stNum(const __FlashStringHelper *name, uint32_t got, uint32_t expect, uint8_t digits) {
  char b[12];
  bool ok = got == expect;
  snprintf_P(b, sizeof(b), digits == 8 ? PSTR("%08lu") : PSTR("%06lu"), (unsigned long)got);
  Serial.print(F("  "));
  Serial.print(name);
  Serial.print(F(" = "));
  Serial.print(b);
  Serial.println(ok ? F("  PASS") : F("  FAIL"));
  return ok;
}

static const char HX_ABC[]   PROGMEM = "a9993e364706816aba3e25717850c26c9cd0d89d";
static const char HX_EMPTY[] PROGMEM = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
static const char HX_448[]   PROGMEM = "84983e441c3bd26ebaae4aa1f95129e5e54670f1";
static const char HX_HM1[]   PROGMEM = "b617318655057264e28bc0b6fb378c8ef146be00";
static const char HX_HM2[]   PROGMEM = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79";
static const char HX_B32[]   PROGMEM = "48656c6c6f21deadbeef";
static const char MSG_448[]  PROGMEM = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
static const char MSG_HM2[]  PROGMEM = "what do ya want for nothing?";
static const char RFC_KEY[]  PROGMEM = "12345678901234567890";
static const char RFC_B32[]  PROGMEM = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

void selfTest() {
  uint8_t h[20], key[20], buf[64];
  char txt[60];
  uint8_t pass = 0, total = 0;
  int16_t n;
  unsigned long t0, dt;
  DateTime dtm;

  Serial.println(F("SELFTEST: SHA-1 (FIPS 180-4)"));
  sha1((const uint8_t *)"abc", 3, h);
  total++; pass += stHex(F("SHA1(\"abc\")"), h, 20, HX_ABC);
  sha1((const uint8_t *)"", 0, h);
  total++; pass += stHex(F("SHA1(\"\")"), h, 20, HX_EMPTY);
  strcpy_P(txt, MSG_448);
  sha1((const uint8_t *)txt, strlen(txt), h);   // 56 байт: длина уходит во 2-й блок
  total++; pass += stHex(F("SHA1(448 bit)"), h, 20, HX_448);

  Serial.println(F("SELFTEST: HMAC-SHA1 (RFC 2202)"));
  memset(buf, 0x0B, 20);
  hmac_sha1(buf, 20, (const uint8_t *)"Hi There", 8, h);
  total++; pass += stHex(F("HMAC case 1"), h, 20, HX_HM1);
  strcpy_P(txt, MSG_HM2);
  hmac_sha1((const uint8_t *)"Jefe", 4, (const uint8_t *)txt, strlen(txt), h);
  total++; pass += stHex(F("HMAC case 2"), h, 20, HX_HM2);

  Serial.println(F("SELFTEST: Base32 (RFC 4648)"));
  n = base32_decode("JBSWY3DPEHPK3PXP", buf, sizeof(buf));
  total++; pass += (n == 10) && stHex(F("B32(JBSWY3DPEHPK3PXP)"), buf, 10, HX_B32);
  strcpy_P(txt, RFC_B32);
  n = base32_decode(txt, key, sizeof(key));
  memcpy_P(buf, RFC_KEY, 20);
  total++;
  if (n == 20 && memcmp(key, buf, 20) == 0) { pass++; Serial.println(F("  B32(RFC key) = \"12345678901234567890\"  PASS")); }
  else Serial.println(F("  B32(RFC key)  FAIL"));

  Serial.println(F("SELFTEST: TOTP (RFC 6238, key \"12345678901234567890\")"));
  memcpy_P(key, RFC_KEY, 20);
  total++; pass += stNum(F("T=59         6 dig"), hotp(key, 20, 59 / TOTP_STEP, 6), 287082UL, 6);
  total++; pass += stNum(F("T=59         8 dig"), hotp(key, 20, 59 / TOTP_STEP, 8), 94287082UL, 8);
  total++; pass += stNum(F("T=1111111109 8 dig"), hotp(key, 20, 1111111109UL / TOTP_STEP, 8), 7081804UL, 8);
  total++; pass += stNum(F("T=1234567890 8 dig"), hotp(key, 20, 1234567890UL / TOTP_STEP, 8), 89005924UL, 8);
  total++; pass += stNum(F("T=2000000000 8 dig"), hotp(key, 20, 2000000000UL / TOTP_STEP, 8), 69279037UL, 8);

  Serial.println(F("SELFTEST: Unix time <-> date"));
  unix_to_dt(1234567890UL, &dtm);
  total++;
  if (dtm.year == 2009 && dtm.mon == 2 && dtm.day == 13 && dtm.hour == 23 &&
      dtm.min == 31 && dtm.sec == 30 && dt_to_unix(&dtm) == 1234567890UL) {
    pass++;
    Serial.println(F("  1234567890 = 2009-02-13 23:31:30  PASS"));
  } else {
    Serial.println(F("  1234567890  FAIL"));
  }

  t0 = micros();
  hotp(key, 20, 1, 6);
  dt = micros() - t0;
  Serial.print(F("  one TOTP computation: "));
  Serial.print(dt);
  Serial.println(F(" us"));

  memset(key, 0, sizeof(key));
  memset(buf, 0, sizeof(buf));
  memset(h, 0, sizeof(h));
  Serial.print(F("SELFTEST RESULT: "));
  Serial.print(pass);
  Serial.print('/');
  Serial.print(total);
  Serial.println(pass == total ? F(" PASS") : F(" FAIL"));
}

void printHelp() {
  Serial.println(F("Commands:"));
  Serial.println(F("  SECRET <base32>   set TOTP secret, e.g. SECRET JBSWY3DPEHPK3PXP"));
  Serial.println(F("  SET TIME <unix>   set DS1307 to UTC Unix time"));
  Serial.println(F("  TIME              show current UTC time"));
  Serial.println(F("  STATUS            show lock state"));
  Serial.println(F("  SELFTEST          check SHA-1, HMAC, TOTP on test vectors"));
  Serial.println(F("Keypad: 6 digits+# TOTP, 8 digits+# master, * del, C clear, A setup, D close"));
}

void printTime() {
  if (!rtcOk) { Serial.println(F("TIME: RTC error")); return; }
  Serial.print(F("TIME "));
  printDateTime(nowUnix);
  Serial.print(F(" UTC, unix="));
  Serial.print(nowUnix);
  Serial.print(F(", step="));
  Serial.print(nowUnix / TOTP_STEP);
  Serial.print(F(", code changes in "));
  Serial.print(TOTP_STEP - nowUnix % TOTP_STEP);
  Serial.println(F(" s"));
}

void printStatus() {
  Serial.print(F("STATUS mode="));
  printMode(mode);
  Serial.print(F(" secret="));
  if (cfg.secretLen) { Serial.print(F("set(")); Serial.print(cfg.secretLen); Serial.print(F(" bytes)")); }
  else Serial.print(F("none"));
  Serial.print(F(" fails="));
  Serial.print(cfg.failCount);
  Serial.print('/');
  Serial.print(MAX_FAILS);
  Serial.print(F(" blocks="));
  Serial.print(cfg.blockLevel);
  if (mode == BLOCKED && rtcOk && cfg.blockUntil > nowUnix) {
    Serial.print(F(" blockLeft="));
    Serial.print(cfg.blockUntil - nowUnix);
    Serial.print('s');
  }
  Serial.print(F(" rtc="));
  Serial.println(rtcOk ? F("ok") : F("error"));
}

void cmdSetTime(const char *s) {
  uint32_t v = 0;
  uint8_t digits = 0;
  while (*s == ' ') s++;
  while (*s >= '0' && *s <= '9') {
    uint8_t dgt = (uint8_t)(*s++ - '0');
    if (v > 429496729UL || (v == 429496729UL && dgt > 5)) { digits = 0; break; }
    v = v * 10 + dgt;
    digits++;
  }
  while (*s == ' ') s++;
  if (!digits || *s) { Serial.println(F("ERR usage: SET TIME <unix seconds>")); return; }
  if (v < 946684800UL || v > 4102444799UL) {     // DS1307 хранит годы 2000..2099
    Serial.println(F("ERR time must be in years 2000..2099"));
    return;
  }
  if (!rtcWrite(v)) { Serial.println(F("ERR DS1307 not responding")); return; }
  updateClock();
  logStart();
  Serial.print(F("TIME set to "));
  printDateTime(v);
  Serial.print(F(" UTC (unix "));
  Serial.print(v);
  Serial.println(')');
}

void cmdSecret(const char *s) {
  uint8_t tmp[SECRET_MAX];
  int16_t n = base32_decode(s, tmp, SECRET_MAX);
  if (n == -1) { Serial.println(F("ERR invalid Base32 character (A-Z, 2-7)")); return; }
  if (n == -2) { Serial.println(F("ERR secret too long (max 40 bytes)")); return; }
  if (n < SECRET_MIN) { Serial.println(F("ERR secret too short (min 16 Base32 chars)")); memset(tmp, 0, sizeof(tmp)); return; }
  memcpy(cfg.secret, tmp, n);
  memset(cfg.secret + n, 0, SECRET_MAX - n);
  cfg.secretLen = (uint8_t)n;
  cfg.lastCounter = 0;
  cfg.failCount = 0;
  saveCfg();
  memset(tmp, 0, sizeof(tmp));
  logStart();
  Serial.print(F("SECRET stored in EEPROM ("));    // сам секрет в журнал не пишется
  Serial.print(n);
  Serial.println(F(" bytes)"));
  if (mode == NO_SECRET) setMode(LOCKED);
}

void handleCommand(char *s) {
  char *p, *end;
  while (*s == ' ') s++;
  for (p = s; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
  end = s + strlen(s);
  while (end > s && end[-1] == ' ') *--end = 0;
  if (!*s) return;

  if (!strcmp_P(s, PSTR("HELP"))) printHelp();
  else if (!strcmp_P(s, PSTR("SELFTEST"))) selfTest();
  else if (!strcmp_P(s, PSTR("STATUS"))) printStatus();
  else if (!strcmp_P(s, PSTR("TIME"))) printTime();
  else if (!strncmp_P(s, PSTR("SET TIME "), 9)) cmdSetTime(s + 9);
  else if (!strncmp_P(s, PSTR("SECRET "), 7)) cmdSecret(s + 7);
  else Serial.println(F("ERR unknown command, type HELP"));
}

void finishLine() {
  if (lineLen || lineOverflow) {
    line[lineLen] = 0;
    if (lineOverflow) Serial.println(F("ERR line too long"));
    else handleCommand(line);
  }
  memset(line, 0, sizeof(line));                 // в буфере мог быть секрет
  lineLen = 0;
  lineOverflow = false;
}

// Строка завершается CR/LF или паузой 150 мс (если терминал не шлёт перевод строки)
void pollSerial() {
  while (Serial.available()) {
    char ch = (char)Serial.read();
    lastRxMs = millis();
    if (ch == '\r' || ch == '\n') finishLine();
    else if (lineLen < LINE_MAX - 1) line[lineLen++] = ch;
    else lineOverflow = true;
  }
  if ((lineLen || lineOverflow) && millis() - lastRxMs > 150) finishLine();
}

/* ================================ setup / loop ========================== */
void setup() {
  uint8_t i;
  Serial.begin(9600);
  for (i = 0; i < 4; i++) {
    pinMode(ROW_PINS[i], INPUT);
    pinMode(COL_PINS[i], INPUT_PULLUP);
  }
  pinMode(PIN_LED_GREEN, OUTPUT);
  pinMode(PIN_LED_RED, OUTPUT);
  pinMode(PIN_AUDIO, OUTPUT);
  servo.attach(PIN_SERVO);
  servo.write(SERVO_CLOSED);

  Wire.begin();
#if defined(WIRE_HAS_TIMEOUT)
  Wire.setWireTimeout(3000, true);               // не зависать, если устройство не отвечает
#endif
  lcdInit();
  lcdPrintLine(0, "TOTP lock  13 PK");
  lcdPrintLine(1, "Starting...");

  Serial.println(F("=== TOTP lock (RFC 6238), team 13 PK ==="));
  loadCfg();
  rtcInit();
  updateClock();

  if (cfg.blockUntil && rtcOk && cfg.blockUntil > nowUnix) {
    mode = LOCKED;
    logLine(F("Block is still active after reset"));
    setMode(BLOCKED);                            // перезагрузка не снимает блокировку
  } else {
    if (cfg.blockUntil) { cfg.blockUntil = 0; saveCfg(); }
    setMode(idleMode());
  }
  if (!cfg.secretLen) Serial.println(F("No secret. Send: SECRET <base32>"));
  Serial.println(F("Type HELP for commands"));
}

void loop() {
  unsigned long ms = millis();
  char k;

  pollSerial();

  if (ms - lastRtcMs >= 200) { lastRtcMs = ms; updateClock(); }

  if (ms - lastScanMs >= 10) {
    lastScanMs = ms;
    k = keypadTask();
    if (k) handleKey(k);
  }

  if (mode == OPEN && (long)(millis() - openUntilMs) >= 0) closeLock(F("auto"));
  if (mode == ENTERING && millis() - lastKeyMs > INPUT_TIMEOUT_MS) {
    logLine(F("Input timeout"));
    setMode(LOCKED);
  }
  if (mode == SETUP && millis() - lastKeyMs > SETUP_TIMEOUT_MS) {
    logLine(F("SETUP: timeout"));
    setMode(idleMode());
  }
  if (mode == BLOCKED) checkBlockEnd();

  soundTask();
  updateLeds();

  if (ms - lastLcdMs >= 100) { lastLcdMs = ms; renderLcd(); }
}
