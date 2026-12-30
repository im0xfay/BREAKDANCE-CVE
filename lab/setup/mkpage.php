<?php
// Create a Breakdance page whose Google Map address = URL parameter dynamic data
$id = wp_insert_post([
  'post_title'  => 'BD PoC',
  'post_name'   => 'bdpoc',
  'post_type'   => 'page',
  'post_status' => 'publish',
  'post_content'=> '',
]);
if (is_wp_error($id)) { echo $id->get_error_message(); exit(1); }

$tree = [
  'root' => [
    'id' => 1,
    'data' => ['type' => 'root', 'properties' => []],
    'children' => [
      [
        'id' => 200,
        'data' => [
          'type' => 'EssentialElements\\GoogleMap',
          'properties' => [
            'content' => [
              'content' => [
                'use_without_api_key' => true,
                'address' => "[breakdance_dynamic field='url_parameters' params='{\"parameter_name\":\"x\"}']",
                'zoom' => 14,
              ],
            ],
          ],
        ],
        'children' => [],
      ],
    ],
  ],
];

delete_post_meta($id, '_breakdance_data');
\Breakdance\Data\set_meta($id, '_breakdance_data', ['tree_json_string' => wp_json_encode($tree)]);
var_dump(\Breakdance\Data\get_tree($id) !== false);
echo "PAGE_ID=$id\nURL=" . get_permalink($id) . "\n";
