<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use ZanHosting\ZanCrypto\_dto\PemBlock;
use function base64_decode;
use function base64_encode;
use function chunk_split;
use function count;
use function in_array;
use function preg_match;
use function preg_replace;
use function strlen;
use function strpos;
use function substr;
use function trim;
use const PREG_OFFSET_CAPTURE;

/**
 * Strict PEM parser and encoder (RFC 7468): extracts every block between
 * matching BEGIN and END lines and decodes base64 strictly, ignoring any
 * surrounding commentary. External PEM passed to OpenSSL is always rebuilt
 * via encode() from decoded DER, because OpenSSL otherwise interprets strings
 * such as `file://` paths as local files.
 */
final class Pem
{
    private function __construct() {}

    /**
     * Returns every PEM block in order, or null if any block's base64 is invalid.
     *
     * @return list<PemBlock>|null
     */
    public static function blocks(string $text): ?array
    {
        $blocks = [];
        foreach (self::labeledBodies(text: $text) as [$label, $body]) {
            $base64 = preg_replace(
                pattern: '/\s+/',
                replacement: '',
                subject: trim(string: $body),
            );
            // Strict base64 requires full padded groups of four characters.
            $der =
                $base64 === null || strlen(string: $base64) % 4 !== 0
                    ? false
                    : base64_decode(
                        string: $base64,
                        strict: true,
                    );
            if ($der === false || $der === '') {
                return null;
            }
            $blocks[] = new PemBlock(label: $label, der: $der);
        }
        return $blocks;
    }

    /**
     * The label and the text between the lines of each block, in order. A BEGIN
     * line without an END line of its label after it is commentary. Every part
     * of the text is read a fixed number of times, so the time grows only with
     * its length, whatever it holds.
     *
     * @return list<array{string, string}>
     */
    private static function labeledBodies(string $text): array
    {
        /** @var array<int|string, int> $lastEnds Where the last END line of each label begins. */
        $lastEnds = [];
        $at = 0;
        while (
            preg_match(
                pattern: '/-----END ([A-Z0-9 ]++)(?=-----)/',
                subject: $text,
                matches: $end,
                flags: PREG_OFFSET_CAPTURE,
                offset: $at,
            ) === 1
        ) {
            $lastEnds[$end[1][0]] = $end[0][1];
            $at = $end[0][1] + strlen(string: $end[0][0]);
        }
        $bodies = [];
        $at = 0;
        while (
            preg_match(
                pattern: '/-----BEGIN ([A-Z0-9 ]++)-----\r?\n/',
                subject: $text,
                matches: $begin,
                flags: PREG_OFFSET_CAPTURE,
                offset: $at,
            ) === 1
        ) {
            $label = $begin[1][0];
            $at = $begin[0][1] + strlen(string: $begin[0][0]);
            if (($lastEnds[$label] ?? -1) < $at) {
                continue;
            }
            $endLine = "-----END {$label}-----";
            $end = (int)strpos(
                haystack: $text,
                needle: $endLine,
                offset: $at,
            );
            $bodies[] = [
                $label,
                substr(
                    string: $text,
                    offset: $at,
                    length: $end - $at,
                ),
            ];
            $at = $end + strlen(string: $endLine);
        }
        return $bodies;
    }

    /**
     * Returns the sole PEM block if its label is in `$labels`; returns null if
     * there are zero, multiple, or differently labeled blocks.
     *
     * @param list<string> $labels
     */
    public static function single(string $text, array $labels): ?PemBlock
    {
        $blocks = self::blocks(text: $text);
        $one =
            $blocks !== null
            && count(value: $blocks) === 1
            && in_array(
                needle: $blocks[0]->label,
                haystack: $labels,
                strict: true,
            );
        return $one ? $blocks[0] : null;
    }

    /** Encodes a block as PEM text with 64-character base64 lines. */
    public static function encode(PemBlock $block): string
    {
        $base64 = chunk_split(
            string: base64_encode(string: $block->der),
            length: 64,
            separator: "\n",
        );
        return "-----BEGIN {$block->label}-----\n{$base64}-----END {$block->label}-----\n";
    }
}
