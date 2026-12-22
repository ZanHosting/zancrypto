<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use ZanHosting\ZanCrypto\_dto\PemBlock;
use function base64_decode;
use function base64_encode;
use function chunk_split;
use function count;
use function in_array;
use function preg_match_all;
use function preg_replace;
use function strlen;
use function trim;
use const PREG_SET_ORDER;

/**
 * PEM text read strictly (RFC 7468): every block between a BEGIN line and
 * the END line of the same label, its base64 decoded strictly. Text around
 * the blocks, such as the explanations some tools print, is passed over.
 * OpenSSL is only ever given outside PEM as encode() rebuilds it from a
 * block's DER: it takes other text, such as a file:// path, as a file to
 * read on the server.
 */
final class Pem
{
    private function __construct() {}

    /**
     * Every block, in order; null when a block's base64 is not well formed.
     *
     * @return list<PemBlock>|null
     */
    public static function blocks(string $text): ?array
    {
        preg_match_all(
            pattern: '/-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----/s',
            subject: $text,
            matches: $found,
            flags: PREG_SET_ORDER,
        );
        $blocks = [];
        foreach ($found as [, $label, $body]) {
            $base64 = preg_replace(
                pattern: '/\s+/',
                replacement: '',
                subject: trim(string: $body),
            );
            // Strict base64 keeps its padding: whole groups of four.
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
     * The one block a text holds, when its label is one of `$labels`; null
     * when it holds none, more than one, or another kind.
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

    /** A block as PEM text: its BEGIN line, its DER in base64 lines of 64, and its END line. */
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
