<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

/**
 * Builds the ordered list of easily guessed passwords.
 *
 * The weak password audit (hash comparison) only uses the words hardcoded in this class: well-known passwords and a long
 * list of brand, default, role, city, season and other common words, each combined with the capitalisation, leetspeak,
 * number, symbol and year patterns people use to pass length rules ("Solution25#", "Shopware2026!", "Adm1n123").
 * Nothing that can be edited in the Administration (custom words, shop name, sales channel or user names) feeds the
 * audit: otherwise an administrator could plant a guess and watch whether an account gets flagged, turning the audit into
 * a password oracle. The password policy (plain-text check while a password is being chosen) may add the account's and
 * the shop's words, because it only judges the password of the person who is typing it.
 *
 * Most likely candidates come first. Every hash comparison costs a full bcrypt/argon round, so the depth caps the size.
 */
final class WeakPasswordWordlist
{
    public const DEPTHS = ['quick', 'standard', 'thorough'];

    /** Upper bound per depth; the list is ordered by likelihood, so the cut drops the least likely candidates. */
    public const LIMITS = ['quick' => 500, 'standard' => 2500, 'thorough' => 12000];

    /** Well-known passwords from public breach statistics (most common first), plus Shopware/German/admin defaults. */
    private const COMMON = [
        '123456', 'password', '12345678', '123456789', 'admin', 'qwerty', 'shopware', '12345', 'admin123', 'password1',
        '1234567890', 'shopware123', 'shopware6', 'test', 'test123', 'demo', 'demo123', 'passwort', 'passwort1', 'hallo123',
        'qwertz', 'qwertz123', '123123', '111111', 'abc123', 'letmein', 'welcome', 'welcome1', 'changeme', 'secret',
        'root', 'toor', 'master', 'default', 'iloveyou', '1q2w3e4r', '1qaz2wsx', 'qwerty123', 'asdf1234', '000000',
        'P@ssw0rd', 'P@ssword1', 'Passw0rd', 'Passwort1!', 'Password1!', 'Password123', 'Password123!', 'Admin123!', 'Admin@123', 'Welcome1!',
        'Shopware1!', 'Shopware123!', 'shopadmin', 'administrator', 'admin1234', 'adminadmin', 'Start123', 'start123', 'Start123!', 'Hallo123!',
        'Passwort123', 'Passwort123!', 'Passwort!', 'Geheim123!', 'Qwertz123!', 'Qwerty123!', 'Admin1234!', 'Test123!', 'Demo123!', 'Shop123!',
        'monkey', 'dragon', 'sunshine', 'princess', 'football', 'baseball', 'superman', 'trustno1', 'whatever', 'freedom',
        'zaq12wsx', 'qazwsx', '987654321', '654321', '7777777', '121212', '112233', 'aa123456', 'a123456', 'azerty',
        'Willkommen1', 'willkommen', 'Geheim123', 'geheim', 'Hallo1234', 'Test1234', 'Test1234!', 'Demo1234', 'Shop1234', 'shop123',
        'magento', 'wordpress', 'woocommerce', 'oxid', 'shopware5', 'sw6admin', 'swadmin', 'adminshop', 'onlineshop', 'webshop',
        'abcd1234', 'abcdef', 'qwe123', 'q1w2e3r4', '1q2w3e', 'zxcvbnm', 'asdfgh', 'asdfghjkl', '11111111', '00000000',
        '88888888', '123qwe', 'qweasd', 'passwort2', 'password2', 'Ab123456', 'Aa123456', 'Abc12345', 'Abc123!', 'Abcd1234!',
    ];

    /** Hardcoded words, most relevant first; the first ten are "core" words that get every pattern at every depth. */
    private const BRAND = [
        // core
        'shopware', 'solution25', 'solution', 'admin', 'password', 'passwort', 'shop', 'sol25', 'solutions25', 'administrator',
        // brand and platform variants
        'shopware6', 'sw6', 'shopware5', 'solution-25', 'solution_25', 'solutions', 's25', 'shopadmin', 'shopowner', 'webadmin',
        'sysadmin', 'superadmin', 'superuser', 'root', 'user', 'benutzer', 'guest', 'gast', 'demo', 'test',
        'tester', 'testing', 'staging', 'stage', 'live', 'prod', 'production', 'dev', 'develop', 'developer',
        'backend', 'frontend', 'ecommerce', 'commerce', 'webshop', 'onlineshop', 'store', 'onlinestore', 'shopping', 'checkout',
        'warenkorb', 'bestellung', 'order', 'kunde', 'kunden', 'customer', 'service', 'support', 'office', 'buero',
        'info', 'kontakt', 'contact', 'sales', 'verkauf', 'vertrieb', 'marketing', 'lager', 'logistik', 'versand',
        'buchhaltung', 'accounting', 'finance', 'manager', 'chef', 'boss', 'team', 'mitarbeiter', 'agentur', 'agency',
        'company', 'firma', 'welcome', 'willkommen', 'hallo', 'hello', 'changeme', 'secret', 'geheim', 'master',
        'qwerty', 'qwertz', 'asdf', 'letmein', 'login', 'access', 'zugang', 'sicher', 'security', 'privat',
        // other shop systems and tools
        'magento', 'wordpress', 'woocommerce', 'oxid', 'plentymarkets', 'jtl', 'prestashop', 'shopify', 'symfony', 'php',
        'mysql', 'linux', 'server', 'hosting', 'docker', 'ddev', 'github', 'gitlab', 'google', 'microsoft',
        // places
        'prishtina', 'pristina', 'kosovo', 'kosova', 'tirana', 'albania', 'shqiperia', 'bremen', 'hamburg', 'berlin',
        'muenchen', 'munich', 'koeln', 'frankfurt', 'stuttgart', 'duesseldorf', 'leipzig', 'hannover', 'wien', 'zuerich',
        'newyork', 'london', 'paris', 'deutschland', 'germany', 'europe', 'europa', 'schweiz', 'austria', 'oesterreich',
        // seasons and months
        'sommer', 'summer', 'winter', 'fruehling', 'spring', 'herbst', 'autumn', 'januar', 'februar', 'maerz',
        'april', 'mai', 'juni', 'juli', 'august', 'september', 'oktober', 'november', 'dezember', 'december',
        // personal favourites
        'sonne', 'sunshine', 'liebe', 'love', 'schatz', 'baby', 'familie', 'family', 'freiheit', 'freedom',
        'dragon', 'monkey', 'tiger', 'lion', 'fussball', 'football', 'soccer', 'bayern', 'dortmund', 'schalke',
        'werder', 'barcelona', 'realmadrid', 'chelsea', 'arsenal', 'computer', 'internet', 'laptop', 'iphone', 'samsung',
        'apple', 'amazon', 'paypal', 'klarna', 'stripe', 'bitcoin', 'money', 'geld', 'happy', 'lucky',
    ];

    private const CORE_BRAND = 10;

    /**
     * @param list<string> $personalWords account words; only the password policy passes them (never the hash audit)
     * @param list<string> $shopWords     shop words; only the password policy passes them (never the hash audit)
     *
     * @return list<array{0: string, 1: string}> [candidate, category] in checking order, without duplicates
     */
    public function candidates(string $depth, array $personalWords = [], array $shopWords = [], ?int $year = null): array
    {
        $depth = in_array($depth, self::DEPTHS, true) ? $depth : 'standard';
        $year ??= (int) gmdate('Y');
        $out = [];
        $add = static function (string $candidate, string $category) use (&$out): void {
            if ($candidate !== '' && strlen($candidate) <= 72 && !isset($out[$candidate])) { // bcrypt only reads 72 bytes
                $out[$candidate] = $category;
            }
        };
        $variants = static function (array $groups, array $suffixes, bool $upper, bool $leet) use ($add): void {
            foreach ($suffixes as $suffix) {
                foreach ($groups as $category => $words) {
                    foreach ($words as $word) {
                        foreach ($leet ? self::leet($word) : self::cases($word, $upper) as $variant) {
                            $add($variant . $suffix, $category);
                        }
                    }
                }
            }
        };

        $core = array_filter(['personal' => self::words($personalWords, 6), 'shop' => self::words($shopWords, 10),
            'brand' => array_slice(self::BRAND, 0, self::CORE_BRAND)]);
        $extended = ['brand' => array_slice(self::BRAND, self::CORE_BRAND)];
        $suffix1 = ['', '1', '123', '!', '#', '1!', '123!', (string) $year, $year . '!', '25'];
        $suffix2 = [(string) ($year - 1), (string) ($year - 2), '12', '1234', '!!', '@', ($year - 1) . '!', '12345', '01', '#1',
            '1#', '123#', '.', '*', '$', '?', '1234!', (string) ($year + 1), '@' . $year, '#' . $year];
        $suffix3 = ['123456', '_', '-', '#123', '@123', '!1', '1!!', '00', '007', '99', '2', '3', '11', '69', '77',
            (string) ($year - 3), (string) ($year - 4), (string) ($year - 5), $year . '#', 'admin', '!@#', '1234567', '321'];

        foreach (array_slice(self::COMMON, 0, $depth === 'quick' ? 60 : count(self::COMMON)) as $candidate) {
            $add($candidate, 'common');
        }
        $variants($core, $suffix1, false, false);
        if ($depth === 'quick') {
            $variants(['brand' => array_slice($extended['brand'], 0, 30)], ['', '1', '123', '!'], false, false);

            return self::pairs($out, self::LIMITS[$depth]);
        }

        $variants($core, array_slice($suffix1, 0, 7), false, true);
        $variants($core, array_slice($suffix2, 0, 10), false, false);
        $variants($extended, array_slice($suffix1, 0, 7), false, false);
        if ($depth === 'standard') {
            return self::pairs($out, self::LIMITS[$depth]);
        }

        $all = $core;
        $all['brand'] = self::BRAND;
        $variants($all, array_merge($suffix1, $suffix2), true, false);
        $variants($all, $suffix1, false, true);
        $variants($all, $suffix3, false, false);
        foreach ($all as $category => $words) {
            foreach ($words as $word) {
                foreach (['!', '#', '1', '123'] as $prefix) {
                    $add($prefix . $word, $category);
                    $add($prefix . ucfirst($word), $category);
                }
            }
        }

        return self::pairs($out, self::LIMITS[$depth]);
    }

    /** True when the plain password is one of the candidates (used by the password policy, no hashing involved). */
    public function contains(string $password, array $personalWords, array $shopWords): ?string
    {
        foreach ($this->candidates('thorough', $personalWords, $shopWords) as [$candidate, $category]) {
            if (hash_equals($candidate, $password)) {
                return $category;
            }
        }

        return null;
    }

    /**
     * Normalises raw words: lower case, split e-mail/name parts and hostnames, keep 3-40 characters.
     *
     * @param list<string> $raw
     *
     * @return list<string>
     */
    public static function words(array $raw, int $max = 12): array
    {
        $words = [];
        $push = static function (string $word) use (&$words): void {
            $word = preg_replace('/[^\p{L}\p{N}\-_]/u', '', $word) ?? '';
            $length = mb_strlen($word);
            if ($length >= 3 && $length <= 40 && !in_array(mb_strtolower($word), array_map('mb_strtolower', $words), true)) {
                $words[] = $word;
            }
        };
        foreach ($raw as $value) {
            $value = trim((string) $value);
            if ($value === '') {
                continue;
            }
            if (str_contains($value, '@')) {
                $value = (string) strstr($value, '@', true); // e-mail: only the name part belongs to the person
            } elseif (str_contains($value, '://') || preg_match('/^[\w\-]+(\.[\w\-]+)+$/u', $value)) {
                $host = (string) parse_url(str_contains($value, '://') ? $value : 'http://' . $value, PHP_URL_HOST);
                $labels = array_values(array_filter(explode('.', preg_replace('/^www\./i', '', $host) ?? $host), 'strlen'));
                foreach (array_slice($labels, 0, max(1, count($labels) - 1)) as $label) { // drop the top-level domain
                    $push($label);
                    $push(str_replace(['-', '_'], '', $label));
                    foreach (preg_split('/[\-_]+/', $label, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $part) {
                        $push($part);
                    }
                }
                continue;
            }
            $parts = preg_split('/[\s._\-+]+/u', $value, -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $push(implode('', $parts));
            if (count($parts) > 1) {
                foreach ($parts as $part) {
                    $push($part);
                }
            }
        }

        return array_slice($words, 0, $max);
    }

    /** @return list<string> */
    private static function cases(string $word, bool $upper): array
    {
        $lower = mb_strtolower($word);
        $variants = [$lower, mb_strtoupper(mb_substr($lower, 0, 1)) . mb_substr($lower, 1), $word];
        if ($upper) {
            $variants[] = mb_strtoupper($lower);
        }

        return array_values(array_unique($variants));
    }

    /** @return list<string> */
    private static function leet(string $word): array
    {
        $lower = mb_strtolower($word);
        $leet = strtr($lower, ['a' => '@', 'o' => '0', 'e' => '3', 'i' => '1', 's' => '$']);
        $soft = strtr($lower, ['a' => '4', 'o' => '0', 'e' => '3', 'i' => '1']);
        $vowels = strtr($lower, ['o' => '0', 'e' => '3', 'i' => '1']);
        $variants = [];
        foreach ([$vowels, $leet, $soft] as $variant) {
            if ($variant !== $lower) {
                $variants[] = $variant;
                $variants[] = ucfirst($variant);
            }
        }

        return array_values(array_unique($variants));
    }

    /**
     * @param array<string, string> $map
     *
     * @return list<array{0: string, 1: string}>
     */
    private static function pairs(array $map, int $limit = 6000): array
    {
        $map = array_slice($map, 0, $limit, true);
        $pairs = [];
        foreach ($map as $candidate => $category) {
            $pairs[] = [(string) $candidate, $category];
        }

        return $pairs;
    }
}
