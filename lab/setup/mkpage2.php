<?php
// Page with 3 sinks: GoogleMap(x) + FormBuilder(y) + FOEmbed(z)
$id = wp_insert_post([
  'post_title'  => 'BD PoC 2',
  'post_name'   => 'bdpoc2',
  'post_type'   => 'page',
  'post_status' => 'publish',
  'post_content'=> '',
]);
if (is_wp_error($id)) { echo $id->get_error_message(); exit(1); }

$dd = fn($p) => "[breakdance_dynamic field='url_parameters' params='{\"parameter_name\":\"$p\"}']";

$tree = [
  'root' => [
    'id' => 1,
    'data' => ['type' => 'root', 'properties' => []],
    'children' => [
      [
        'id' => 300,
        'data' => [
          'type' => 'EssentialElements\\GoogleMap',
          'properties' => [
            'content' => ['content' => [
              'use_without_api_key' => true,
              'address' => $dd('x'),
              'zoom' => 14,
            ]],
          ],
        ],
        'children' => [],
      ],
      [
        'id' => 301,
        'data' => [
          'type' => 'EssentialElements\\FormBuilder',
          'properties' => [
            'content' => [
              'form' => [
                'form_name' => 'BDLab Form',
                'fields' => [
                  [
                    'type' => 'text',
                    'label' => 'Name',
                    'advanced' => [
                      'required' => false,
                      'id' => 'name',
                      'value' => $dd('y'),
                    ],
                  ],
                ],
                'submit_text' => 'Submit',
                'success_message' => 'ok',
                'error_message' => 'err',
              ],
              'actions' => ['actions' => []],
            ],
          ],
        ],
        'children' => [],
      ],
      [
        'id' => 302,
        'data' => [
          'type' => 'EssentialElements\\FOEmbed',
          'properties' => [
            'content' => ['oembed' => ['content_url' => $dd('z')]],
            'design' => ['oembed' => ['force_iframe_aspect_ratio' => true, 'width' => 16, 'height' => 9]],
          ],
        ],
        'children' => [],
      ],
    ],
  ],
];

delete_post_meta($id, '_breakdance_data');
\Breakdance\Data\set_meta($id, '_breakdance_data', ['tree_json_string' => wp_json_encode($tree)]);
echo "PAGE_ID=$id\nURL=" . get_permalink($id) . "\n";
