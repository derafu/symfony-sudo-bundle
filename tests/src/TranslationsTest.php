<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

/**
 * Every text that the bundle shows has its translation in each language: the
 * texts are searched in the code, the templates and the forms, and they must be
 * in the catalogs of the three languages (and the catalogs must say the same).
 */
#[CoversNothing]
final class TranslationsTest extends TestCase
{
    private const array LOCALES = ['es', 'ht', 'zh_Hans'];

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function domainsProvider(): iterable
    {
        $root = dirname(__DIR__, 2);

        $sudo = [];
        foreach (self::textsOf($root . '/src/Controller/SudoController.php', "/trans\\('([^']+)', \\[\\], 'sudo'\\)/") as $text) {
            $sudo[] = $text;
        }
        foreach (self::textsOf($root . '/templates/confirm.html.twig', "/'([^']+)'\\|trans\\(\\{\\}, 'sudo'\\)/") as $text) {
            $sudo[] = $text;
        }
        // The text of the button of each method of the bundle.
        foreach (glob($root . '/src/Method/*.php') ?: [] as $method) {
            foreach (self::textsOf($method, "/function label\\(\\): string\\s*\\{\\s*return '([^']+)'/") as $text) {
                $sudo[] = $text;
            }
        }
        yield 'sudo' => ['sudo', array_values(array_unique($sudo))];

        $forms = [];
        foreach (glob($root . '/resources/forms/sudo/*.form.php') ?: [] as $form) {
            foreach (self::textsOf($form, "/'title' => '([^']+)'/") as $text) {
                $forms[] = $text;
            }
        }
        yield 'sudo-forms' => ['sudo-forms', array_values(array_unique($forms))];

        $errors = [];
        foreach (glob($root . '/src/Exception/*.php') ?: [] as $exception) {
            // The ones of Symfony (an access denied) never show their message.
            if (!str_contains((string) file_get_contents($exception), 'extends TranslatableRuntimeException')) {
                continue;
            }
            foreach (self::textsOf($exception, "/(?:parent::__construct\\(|new self\\(\\[)\\s*'([^']+)'/") as $text) {
                $errors[] = $text;
            }
        }
        yield 'errors+intl-icu' => ['errors+intl-icu', array_values(array_unique($errors))];
    }

    /**
     * @param list<string> $texts
     */
    #[DataProvider('domainsProvider')]
    public function testEveryTextIsTranslatedInEveryLanguage(string $domain, array $texts): void
    {
        $this->assertNotEmpty($texts, 'No texts were found for ' . $domain . ': the search is wrong.');

        foreach (self::LOCALES as $locale) {
            $catalog = $this->catalog($domain, $locale);
            foreach ($texts as $text) {
                $this->assertArrayHasKey($text, $catalog, $domain . ' (' . $locale . ') has no translation for "' . $text . '".');
                $this->assertNotSame('', trim($catalog[$text]), $domain . ' (' . $locale . ') has an empty translation for "' . $text . '".');
            }
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function domainNamesProvider(): iterable
    {
        foreach (['sudo', 'sudo-forms', 'errors+intl-icu'] as $domain) {
            yield $domain => [$domain];
        }
    }

    #[DataProvider('domainNamesProvider')]
    public function testTheLanguagesHaveTheSameTexts(string $domain): void
    {
        $reference = array_keys($this->catalog($domain, 'es'));
        sort($reference);

        foreach (self::LOCALES as $locale) {
            $keys = array_keys($this->catalog($domain, $locale));
            sort($keys);
            $this->assertSame($reference, $keys, $domain . ' (' . $locale . ') does not have the same texts as the others.');
        }
    }

    /**
     * @return array<string, string>
     */
    private function catalog(string $domain, string $locale): array
    {
        $catalog = Yaml::parseFile(dirname(__DIR__, 2) . '/translations/' . $domain . '.' . $locale . '.yaml');
        $this->assertIsArray($catalog);

        $texts = [];
        foreach ($catalog as $key => $value) {
            $this->assertIsString($value);
            $texts[(string) $key] = $value;
        }

        return $texts;
    }

    /**
     * @return list<string>
     */
    private static function textsOf(string $file, string $pattern): array
    {
        preg_match_all($pattern, (string) file_get_contents($file), $found);

        return $found[1];
    }
}
