package k8sdisallowedrepos

violation[{"msg": msg}] {
  container := input.review.object.spec.containers[_]
  image := container.image
  startswith(image, input.parameters.repos[_])
  msg := sprintf("container <%v> has an invalid image repo <%v>, disallowed repos are %v", [container.name, container.image, input.parameters.repos])
}

violation[{"msg": msg}] {
  container := input.review.object.spec.initContainers[_]
  image := container.image
  startswith(image, input.parameters.repos[_])
  msg := sprintf("initContainer <%v> has an invalid image repo <%v>, disallowed repos are %v", [container.name, container.image, input.parameters.repos])
}

violation[{"msg": msg}] {
  container := input.review.object.spec.ephemeralContainers[_]
  image := container.image
  startswith(image, input.parameters.repos[_])
  msg := sprintf("ephemeralContainer <%v> has an invalid image repo <%v>, disallowed repos are %v", [container.name, container.image, input.parameters.repos])
}

violation[{"msg": msg}] {
  volume := image_volumes[_]
  startswith(volume.image, input.parameters.repos[_])
  msg := sprintf("volume <%v> has an invalid image repo <%v>, disallowed repos are %v", [volume.name, volume.image, input.parameters.repos])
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
