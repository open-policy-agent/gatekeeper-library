package k8sallowedreposv2

test_input_allowed_container {
    inp := { "review": input_review(input_container_allowed), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_container_x2 {
    inp := { "review": input_review(input_container_allowed), "parameters": {"allowedImages": ["other", "allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_dual_container {
    inp := { "review": input_review(input_container_dual_allowed), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_denied_container {
    inp := { "review": input_review(input_container_denied), "parameters": {"allowedImages": ["allowed"]}}
    results := violation with input as inp
    count(results) == 1
}
test_input_denied_container_x2 {
    inp := { "review": input_review(input_container_denied), "parameters": {"allowedImages": ["other", "allowed"]}}
    results := violation with input as inp
    count(results) == 1
}
test_input_denied_dual_container {
    inp := { "review": input_review(input_container_dual_denied), "parameters": {"allowedImages": ["allowed"]}}
    results := violation with input as inp
    count(results) == 2
}
test_input_denied_mixed_container {
    inp := { "review": input_review(array.concat(input_container_allowed, input_container_denied)), "parameters": {"allowedImages": ["allowed/nginx*"]}}
    results := violation with input as inp
    count(results) == 1
}

# init containers
test_input_allowed_container {
    inp := { "review": input_init_review(input_container_allowed), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_container_x2 {
    inp := { "review": input_init_review(input_container_allowed), "parameters": {"allowedImages": ["other", "allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_dual_container {
    inp := { "review": input_init_review(input_container_dual_allowed), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_denied_container {
    inp := { "review": input_init_review(input_container_denied), "parameters": {"allowedImages": ["allowed"]}}
    results := violation with input as inp
    count(results) == 1
}
test_input_denied_container_x2 {
    inp := { "review": input_init_review(input_container_denied), "parameters": {"allowedImages": ["other", "allowed"]}}
    results := violation with input as inp
    count(results) == 1
}
test_input_denied_dual_container {
    inp := { "review": input_init_review(input_container_dual_denied), "parameters": {"allowedImages": ["allowed"]}}
    results := violation with input as inp
    count(results) == 2
}
test_input_denied_mixed_container {
    inp := { "review": input_init_review(array.concat(input_container_allowed, input_container_denied)), "parameters": {"allowedImages": ["allowed/nginx"]}}
    results := violation with input as inp
    count(results) == 1
}

input_review(containers) = output {
    output = {
      "object": {
        "metadata": {
            "name": "nginx"
        },
        "spec": {
            "containers": containers,
        }
      }
     }
}

input_init_review(containers) = output {
    output = {
      "object": {
        "metadata": {
            "name": "nginx"
        },
        "spec": {
            "initContainers": containers,
        }
      }
     }
}

input_container_allowed = [
{
    "name": "nginx",
    "image": "allowed/nginx",
}]

input_container_denied = [
{
    "name": "nginx",
    "image": "denied/nginx",
}]

input_container_dual_allowed = [
{
    "name": "nginx",
    "image": "allowed/nginx",
},
{
    "name": "other",
    "image": "allowed/other",
}]

input_container_dual_denied = [
{
    "name": "nginx",
    "image": "denied/nginx",
},
{
    "name": "other",
    "image": "denied/other",
}]

# image volumes
test_input_allowed_image_volume {
    inp := { "review": input_volume_review(input_volumes_with_image("allowed/model:v1")), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}
test_input_denied_image_volume {
    inp := { "review": input_volume_review(input_volumes_with_image("disallowed/model:v1")), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 1
    results[_].msg == "volume <model> has an invalid image <disallowed/model:v1>, allowed images are [\"allowed/*\"]"
}
test_input_skipped_volumes_without_image_reference {
    inp := { "review": input_volume_review(input_volumes_without_image_reference), "parameters": {"allowedImages": ["allowed/*"]}}
    results := violation with input as inp
    count(results) == 0
}

input_volume_review(volumes) = output {
    output = {
      "object": {
        "metadata": {
            "name": "nginx"
        },
        "spec": {
            "containers": input_container_allowed,
            "volumes": volumes,
        }
      }
     }
}

input_volumes_with_image(reference) = [
{
    "name": "cache",
    "emptyDir": {},
},
{
    "name": "model",
    "image": {"reference": reference, "pullPolicy": "IfNotPresent"},
}]

input_volumes_without_image_reference = [
{
    "name": "cache",
    "emptyDir": {},
},
{
    "name": "config",
    "configMap": {"name": "app-config"},
},
{
    "name": "unset",
    "image": {"pullPolicy": "IfNotPresent"},
},
{
    "name": "empty",
    "image": {"reference": ""},
}]
