<?php

declare(strict_types=1);

/**
 * Confirmation of the password for sudo mode. The context carries the second
 * factors that the user needs (`factors`: name, label and options of the control
 * of each one): the form has a field for each.
 */
return function (array $context = []): array {
    $properties = ['password' => ['type' => 'string', 'title' => 'Password']];
    $required = ['password'];
    $elements = [[
        'type' => 'Control',
        'scope' => '#/properties/password',
        'options' => [
            'type' => 'password',
            'input_group_prepend_icon' => 'fa-solid fa-lock',
        ],
    ]];

    foreach ($context['factors'] ?? [] as $factor) {
        $properties[$factor['name']] = ['type' => 'string', 'title' => $factor['label']];
        $required[] = $factor['name'];
        $elements[] = [
            'type' => 'Control',
            'scope' => '#/properties/' . $factor['name'],
            'options' => $factor['options'],
        ];
    }

    return [
        'schema' => [
            'type' => 'object',
            'properties' => $properties,
            'required' => $required,
        ],
        'uischema' => [
            'type' => 'VerticalLayout',
            'elements' => $elements,
        ],
        'options' => [
            'translation_domain' => 'sudo-forms',
            'action' => $context['action'] ?? '',
            'method' => 'POST',
            'csrf_token_id' => 'sudo',
        ],
    ];
};
