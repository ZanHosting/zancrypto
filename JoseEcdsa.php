<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use ZanHosting\ZanCrypto\_enum\Asn1Type;
use function count;
use function intdiv;
use function str_pad;
use function strlen;
use function substr;
use const STR_PAD_LEFT;

/**
 * Converts between OpenSSL DER-encoded ECDSA signatures (a SEQUENCE of the
 * two INTEGERs `r` and `s`) and JOSE's fixed-width `r || s` format.
 */
final class JoseEcdsa
{
    /**
     * Converts an OpenSSL DER ECDSA signature to JOSE `r || s`, left-padding
     * each integer to half of `$expectedSize`.
     *
     * @return string Empty string on invalid input
     */
    public static function derToJose(
        string $der,
        int $expectedSize = 64,
    ): string {
        if ($expectedSize <= 0 || $expectedSize % 2 !== 0) {
            return '';
        }
        $half = intdiv($expectedSize, 2);
        $signature = Asn1Element::read(der: $der);
        $parts = $signature?->is(type: Asn1Type::SEQUENCE)
            ? $signature->children()
            : null;
        if ($parts === null || count(value: $parts) !== 2) {
            return '';
        }
        $r = $parts[0]->integerBytes();
        $s = $parts[1]->integerBytes();
        $fits =
            $r !== null
            && $s !== null
            && strlen(string: $r) <= $half
            && strlen(string: $s) <= $half;
        if (!$fits) {
            return '';
        }
        return (
            str_pad(
                string: $r,
                length: $half,
                pad_string: "\x00",
                pad_type: STR_PAD_LEFT,
            )
                . str_pad(
                    string: $s,
                    length: $half,
                    pad_string: "\x00",
                    pad_type: STR_PAD_LEFT,
                )
        );
    }

    /**
     * Converts a JOSE `r || s` signature to an OpenSSL DER SEQUENCE.
     *
     * @return string Empty string on invalid input
     */
    public static function joseToDer(string $raw): string
    {
        $length = strlen(string: $raw);
        if ($length === 0 || $length % 2 !== 0) {
            return '';
        }
        $half = intdiv($length, 2);
        return Asn1::sequence(
            Asn1::integer(
                unsignedBytes: substr(string: $raw, offset: 0, length: $half),
            ),
            Asn1::integer(unsignedBytes: substr(string: $raw, offset: $half)),
        );
    }
}
