package k8sdisallowedtags

import data.lib.exempt_container.is_exempt

violation[{"msg": msg}] {
    container := input_containers[_]
    not is_exempt(container)
    tags := [tag_with_prefix | tag := input.parameters.tags[_]; tag_with_prefix := concat(":", ["", tag])]
    strings.any_suffix_match(container.image, tags)
    msg := sprintf("container <%v> uses a disallowed tag <%v>; disallowed tags are %v", [container.name, container.image, input.parameters.tags])
}

violation[{"msg": msg}] {
    container := input_containers[_]
    not is_exempt(container)
    parts := split(container.image, "/")
    not contains(parts[count(parts) - 1], ":")
    msg := sprintf("container <%v> didn't specify an image tag <%v>", [container.name, container.image])
}

violation[{"msg": msg}] {
    volume := image_volumes[_]
    not is_exempt(volume)
    tags := [tag_with_prefix | tag := input.parameters.tags[_]; tag_with_prefix := concat(":", ["", tag])]
    strings.any_suffix_match(volume.image, tags)
    msg := sprintf("volume <%v> uses a disallowed tag <%v>; disallowed tags are %v", [volume.name, volume.image, input.parameters.tags])
}

violation[{"msg": msg}] {
    volume := image_volumes[_]
    not is_exempt(volume)
    parts := split(volume.image, "/")
    not contains(parts[count(parts) - 1], ":")
    msg := sprintf("volume <%v> didn't specify an image tag <%v>", [volume.name, volume.image])
}

input_containers[c] {
    c := input.review.object.spec.containers[_]
}
input_containers[c] {
    c := input.review.object.spec.initContainers[_]
}
input_containers[c] {
    c := input.review.object.spec.ephemeralContainers[_]
}

# Image volumes (spec.volumes[].image) pull their contents from a registry like a
# container image, so their reference is checked by the same rules. Volumes without
# an image source, or with an empty reference, are skipped.
image_volumes[v] {
    volume := input.review.object.spec.volumes[_]
    reference := volume.image.reference
    reference != ""
    v := {"name": volume.name, "image": reference}
}
