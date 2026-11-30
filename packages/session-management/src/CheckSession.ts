import { state } from "@effect-oidc/http/BrowserCookies"

const digest = String.raw`
var range = function (n) { return Array.apply(null, Array(n)).map(function (_, i) { return i }) };
var isPrime = function (n) { return range(n).slice(2).every(function (d) { return n % d !== 0 }) };
var primes = range(312).slice(2).filter(isPrime);
var fraction = function (x) { return ((x - Math.floor(x)) * 4294967296) | 0 };
var K = primes.map(function (p) { return fraction(Math.pow(p, 1 / 3)) });
var H = primes.slice(0, 8).map(function (p) { return fraction(Math.pow(p, 1 / 2)) });
var rotate = function (x, n) { return (x >>> n) | (x << (32 - n)) };
var bytesOf = function (text) { return unescape(encodeURIComponent(text)).split("").map(function (c) { return c.charCodeAt(0) }) };
var zeros = function (n) { return range(n).map(function () { return 0 }) };
var padded = function (bytes) {
  var bits = bytes.length * 8;
  return bytes.concat(128, zeros((((55 - bytes.length) % 64) + 64) % 64), 0, 0, 0, 0, (bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
};
var wordsOf = function (bytes) {
  return range(bytes.length / 4).map(function (i) { return (bytes[4 * i] << 24) | (bytes[4 * i + 1] << 16) | (bytes[4 * i + 2] << 8) | bytes[4 * i + 3] });
};
var expand = function (w) {
  var i = w.length, a = w[i - 15], b = w[i - 2];
  var s0 = rotate(a, 7) ^ rotate(a, 18) ^ (a >>> 3), s1 = rotate(b, 17) ^ rotate(b, 19) ^ (b >>> 10);
  return w.concat((w[i - 16] + s0 + w[i - 7] + s1) | 0);
};
var round = function (s, word, i) {
  var s1 = rotate(s[4], 6) ^ rotate(s[4], 11) ^ rotate(s[4], 25), choose = (s[4] & s[5]) ^ (~s[4] & s[6]);
  var t1 = (s[7] + s1 + choose + K[i] + word) | 0;
  var s0 = rotate(s[0], 2) ^ rotate(s[0], 13) ^ rotate(s[0], 22), most = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);
  return [(t1 + s0 + most) | 0, s[0], s[1], s[2], (s[3] + t1) | 0, s[4], s[5], s[6]];
};
var block = function (h, words) {
  return range(48).reduce(expand, words).reduce(round, h).map(function (v, i) { return (v + h[i]) | 0 });
};
var sha256 = function (text) {
  var words = wordsOf(padded(bytesOf(text)));
  return range(words.length / 16).map(function (i) { return words.slice(16 * i, 16 * i + 16) }).reduce(block, H)
    .map(function (v) { return ("00000000" + (v >>> 0).toString(16)).slice(-8) }).join("");
};`

const answer = String.raw`
var current = function () { return (/(?:^|; )${state}=([^;]*)/.exec(document.cookie) || [])[1] || "" };
var verdict = function (message, origin) {
  var parts = String(message).split(" "), salt = (parts[1] || "").split(".")[1];
  if (parts.length !== 2 || !salt) return "error";
  return sha256([parts[0], origin, current(), salt].join(" ")) + "." + salt === parts[1] ? "unchanged" : "changed";
};
addEventListener("message", function (event) { event.source.postMessage(verdict(event.data, event.origin), event.origin) });`

export const script = `(function () {${digest}${answer}})()`

export const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Session</title></head><body><script>${script}</script></body></html>`
