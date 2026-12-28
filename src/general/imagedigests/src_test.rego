package k8simagedigests

test_input_allowed_container {
    inp := { "review": input_review(input_container_allowed) }
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_container_with_tag_and_digest {
    inp := { "review": input_review(input_container_allowed_with_tag) }
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_containers_with_registered_algorithms {
    inp := { "review": input_review(input_container_allowed_registered_algorithms) }
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_containers_with_unregistered_algorithms {
    inp := { "review": input_review(input_container_allowed_unregistered_algorithms) }
    results := violation with input as inp
    count(results) == 0
}
test_input_denied_container {
    inp := { "review": input_review(input_container_denied) }
    results := violation with input as inp
    count(results) == 1
}
test_input_denied_dual_container {
    inp := { "review": input_review(input_container_dual_denied) }
    results := violation with input as inp
    count(results) == 2
}
test_input_denied_mixed_container {
    inp := { "review": input_review(array.concat(input_container_allowed, input_container_denied)) }
    results := violation with input as inp
    count(results) == 1
}
test_input_denied_mixed_container_with_exemption {
    inp := { "review": input_review(array.concat(input_container_allowed, input_container_denied)), "parameters": {"exemptImages": ["denied/*"]} }
    results := violation with input as inp
    count(results) == 0
}

# init containers
test_input_init_allowed_container {
    inp := { "review": input_init_review(input_container_allowed) }
    results := violation with input as inp
    count(results) == 0
}
test_input_init_allowed_container_with_tag_and_digest {
    inp := { "review": input_init_review(input_container_allowed_with_tag) }
    results := violation with input as inp
    count(results) == 0
}
test_input_init_allowed_containers_with_registered_algorithms {
    inp := { "review": input_init_review(input_container_allowed_registered_algorithms) }
    results := violation with input as inp
    count(results) == 0
}
test_input_init_allowed_containers_with_unregistered_algorithms {
    inp := { "review": input_init_review(input_container_allowed_unregistered_algorithms) }
    results := violation with input as inp
    count(results) == 0
}
test_input_init_denied_container {
    inp := { "review": input_init_review(input_container_denied) }
    results := violation with input as inp
    count(results) == 1
}
test_input_init_denied_dual_container {
    inp := { "review": input_init_review(input_container_dual_denied) }
    results := violation with input as inp
    count(results) == 2
}
test_input_init_denied_mixed_container {
    inp := { "review": input_init_review(array.concat(input_container_allowed, input_container_denied)) }
    results := violation with input as inp
    count(results) == 1
}
test_input_init_denied_mixed_container_with_exemption {
    inp := { "review": input_init_review(array.concat(input_container_allowed, input_container_denied)), "parameters": {"exemptImages": ["denied/*"]} }
    results := violation with input as inp
    count(results) == 0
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

input_container_allowed = [{
    "name": "image-with-sha256",
    "image": "allowed/nginx@sha256:b0ad43f7ee5edbc0effbc14645ae7055e21bc1973aee5150745632a24a752661",
}]

input_container_allowed_with_tag = [{
    "name": "image-with-tag-and-sha256",
    "image": "allowed/nginx:1.19.2@sha256:b0ad43f7ee5edbc0effbc14645ae7055e21bc1973aee5150745632a24a752661",
}]

input_container_allowed_registered_algorithms = [{
    "name": "image-with-sha256",
    "image": "allowed/nginx@sha256:b0ad43f7ee5edbc0effbc14645ae7055e21bc1973aee5150745632a24a752661",
},
{
    "name": "image-with-sha512",
    "image": "allowed/nginx@sha512:4b8bea0e757264767b373ba4963f4e972c428f42bf5335c2abb2e7f15a1b07c8aeddd2e62cacd0f2d669f49d8d975d952031e3041371639ec84baab400ab4802",
}]

input_container_allowed_unregistered_algorithms = [{
    "name": "unreg-multihash",
    "image": "allowed/unreg@multihash+base58:QmRZxt2b1FVZPNqd8hsiykDL3TdBDeTSPX9Kv46HmX4Gx8",
},
{
    "name": "unreg-sha256-with-base64url",
    "image": "allowed/unreg@sha256+b64u:LCa0a2j_xo_5m0U8HTBBNBNCLXBkg7-g-YpeiGJm564",
}]

input_container_denied = [{
    "name": "nginx",
    "image": "denied/nginx:1.19.2",
}]

input_container_dual_denied = [{
    "name": "nginx",
    "image": "denied/nginx:1.19.2",
},
{
    "name": "other",
    "image": "denied/other",
}]

# image volumes
test_input_allowed_image_volume {
    inp := { "review": input_volume_review(input_volumes_with_image("allowed/model@sha256:b0ad43f7ee5edbc0effbc14645ae7055e21bc1973aee5150745632a24a752661")), "parameters": {}}
    results := violation with input as inp
    count(results) == 0
}
test_input_denied_image_volume {
    inp := { "review": input_volume_review(input_volumes_with_image("denied/model:v1")), "parameters": {}}
    results := violation with input as inp
    count(results) == 1
    results[_].msg == "volume <model> uses an image without a digest <denied/model:v1>"
}
test_input_skipped_volumes_without_image_reference {
    inp := { "review": input_volume_review(input_volumes_without_image_reference), "parameters": {}}
    results := violation with input as inp
    count(results) == 0
}
test_input_allowed_image_volume_with_exemption {
    inp := { "review": input_volume_review(input_volumes_with_image("denied/model:v1")), "parameters": {"exemptImages": ["denied/*"]}}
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
