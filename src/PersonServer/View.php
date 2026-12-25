<?php

namespace DreamFactory\Core\AAuth\PersonServer;

use Illuminate\Http\Response;

/**
 * Renders the server-side consent pages: plain PHP templates in resources/views (no Blade compile
 * step, no framework JS). Every value is escaped by the templates through $e(); $tile(), $avatar(),
 * $ident() and $led() return markup built from escaped values.
 */
final class View
{
    /** The DreamFactory mark, in the text colour. The wordmark is resources/views/_logo.php. */
    private const MARK = '<svg viewBox="0 0 19.63 22.1" aria-hidden="true" focusable="false"><path d="M0.37,0L12.96,0Q13.33,0 13.33,0.37C13.33,2.4 14.41,4.07 16.14,5.01C18.29,6.18 19.63,8.6 19.63,11.05C19.63,13.5 18.29,15.92 16.14,17.09C14.41,18.03 13.33,19.7 13.33,21.73Q13.33,22.1 12.96,22.1L0.37,22.1Q0,22.1 0,21.73C0,19.7 1.08,18.03 2.81,17.09C4.96,15.92 6.3,13.5 6.3,11.05C6.3,8.6 4.96,6.18 2.81,5.01C1.08,4.07 0,2.4 0,0.37Q0,0 0.37,0Z"/></svg>';

    public static function dir(): string
    {
        return dirname(__DIR__, 2) . '/resources/views';
    }

    public static function render(string $template, array $vars = []): string
    {
        $file = self::dir() . '/' . $template . '.php';
        if (!is_file($file)) {
            throw new \InvalidArgumentException("View $template not found.");
        }
        $e = static fn ($s): string => self::escape($s);
        $content = (static function (string $__file, array $__vars, \Closure $e, \Closure $tile, \Closure $avatar, \Closure $ident, \Closure $led): string {
            extract($__vars, EXTR_SKIP);
            ob_start();
            try {
                include $__file;
            } finally {
                $out = ob_get_clean();
            }

            return (string)$out;
        })($file, $vars, $e, self::tile(...), self::avatar(...), self::ident(...), self::led(...));

        if ($template === 'layout') {
            return $content;
        }

        return self::render('layout', $vars + ['content' => $content]);
    }

    /**
     * The agent's tile: the DreamFactory mark for our own Playground agent, else the first letter of
     * its name. Agent-supplied logos are never loaded.
     */
    public static function tile(string $name, bool $playground = false, string $class = ''): string
    {
        $cls = trim('tile ' . ($playground ? 'tile-df ' : '') . $class);
        $inner = $playground ? self::MARK : self::escape(self::monogram($name));

        return '<span class="' . self::escape($cls) . '" aria-hidden="true">' . $inner . '</span>';
    }

    /** A person's round initial. */
    public static function avatar(string $name): string
    {
        return '<span class="avatar" aria-hidden="true">' . self::escape(self::monogram($name)) . '</span>';
    }

    /** The state light beside a heading or message: ok, bad, busy or off. */
    public static function led(string $state): string
    {
        return '<svg class="' . self::escape('led ' . $state) . '" viewBox="0 0 18 8" aria-hidden="true"><path d="M0 0h18v8H0z"/><path class="lk" d="M2 2h6v4H2z"/><path class="ac" d="M10 2h6v4h-6z"/></svg>';
    }

    /**
     * An agent id (aauth:name@host) or an email that wraps after the "@" rather than inside the host,
     * so a long one reads as two whole parts on a narrow screen.
     */
    public static function ident(string $id): string
    {
        $at = strrpos($id, '@');
        if ($at === false || $at === strlen($id) - 1) {
            return self::escape($id);
        }

        return self::escape(substr($id, 0, $at + 1)) . '<span class="host">' . self::escape(substr($id, $at + 1)) . '</span>';
    }

    /** First letter or digit of a display name ("aauth:reports@host" counts from "reports"). */
    public static function monogram(string $name): string
    {
        $name = preg_replace('/^aauth:/i', '', trim($name)) ?? '';

        return preg_match('/[\p{L}\p{N}]/u', $name, $m) ? mb_strtoupper($m[0]) : '?';
    }

    /** HTML response with the consent page response headers (CSP, framing, caching). */
    public static function page(string $template, array $vars = [], int $status = 200): Response
    {
        return self::secure(new Response(self::render($template, $vars + ['status' => $status]), $status, ['Content-Type' => 'text/html; charset=UTF-8']));
    }

    public static function secure($response)
    {
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Content-Security-Policy', "frame-ancestors 'none'; default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'");
        $response->headers->set('Cache-Control', 'no-store');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        $response->headers->set('X-Content-Type-Options', 'nosniff');

        return $response;
    }

    private static function escape($s): string
    {
        return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
