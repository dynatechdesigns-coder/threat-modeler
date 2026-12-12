<?php
// Corrected sample: data-only decoding of request data.
$data = json_decode($_GET['data'], true);
echo $data;
