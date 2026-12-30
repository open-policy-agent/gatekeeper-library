package lib.exclude_update

is_update(review) {
    review.operation == "UPDATE"
}

# Ephemeral containers can only be added through an UPDATE on the
# pods/ephemeralcontainers subresource (kubectl debug). That UPDATE carries new
# containers, so it must be validated like a CREATE and is not skipped. The whole
# pod is revalidated on such an update, which is intentional: a debug container
# cannot be added to a pod that is already out of policy.
is_ephemeral_containers_update(review) {
    review.subResource == "ephemeralcontainers"
}

skip_update(review) {
    is_update(review)
    not is_ephemeral_containers_update(review)
}
