package k8sreplicalimits

test_input_empty {
    inp := { "review": empty, "parameters": {}}
    results := violation with input as inp
    count(results) == 0
}

test_input_within_required_replicas {
    inp := { "review": review(6), "parameters": input_parameters_valid_range}
    results := violation with input as inp
    count(results) == 0
}

test_input_exact_required_replicas_min {
    inp := { "review": review(5), "parameters": input_parameters_valid_range}
    results := violation with input as inp
    count(results) == 0
}

test_input_exact_required_replicas_max {
    inp := { "review": review(35), "parameters": input_parameters_valid_range}
    results := violation with input as inp
    count(results) == 0
}

test_input_not_enough_required_replicas {
    inp := { "review": review(1), "parameters": input_parameters_valid_range}
    results := violation with input as inp
    count(results) == 1
}

test_input_too_many_replicas {
    inp := { "review": review(100), "parameters": input_parameters_valid_range}
    results := violation with input as inp
    count(results) == 1
}

test_input_zero_replicas {
    inp := { "review": review(0), "parameters": input_parameters_zero_range}
    results := violation with input as inp
    count(results) == 0
}

# Scaling to 0 via the scale subresource sends a Scale with an empty spec,
# because spec.replicas is omitted when it is 0.
test_input_scale_empty_spec_zero_allowed {
    inp := { "review": review_scale({}), "parameters": input_parameters_multi_range}
    results := violation with input as inp
    count(results) == 0
}

test_input_scale_empty_spec_zero_not_allowed {
    inp := { "review": review_scale({}), "parameters": input_parameters_valid_range}
    results := violation with input as inp
    count(results) == 1
}

test_input_scale_explicit_zero_allowed {
    inp := { "review": review_scale({"replicas": 0}), "parameters": input_parameters_multi_range}
    results := violation with input as inp
    count(results) == 0
}

test_input_scale_between_ranges {
    inp := { "review": review_scale({"replicas": 2}), "parameters": input_parameters_multi_range}
    results := violation with input as inp
    count(results) == 1
}

test_input_scale_within_second_range {
    inp := { "review": review_scale({"replicas": 10}), "parameters": input_parameters_multi_range}
    results := violation with input as inp
    count(results) == 0
}

test_input_scale_above_ranges {
    inp := { "review": review_scale({"replicas": 100}), "parameters": input_parameters_multi_range}
    results := violation with input as inp
    count(results) == 1
}

empty = {
  "object": {
    "metadata": {
      "name": "nginx"
    },
  }
}

review(replicas) = output {
  output = {
    "kind": {
      "kind": "Deployment",
      "version": "v1",
      "group": "apps",
    },
    "object": {
    "metadata": {
        "name": "nginx"
    },
      "spec": {
        "replicas": replicas,
      },
    }
  }
}

review_scale(spec) = output {
  output = {
    "kind": {
      "kind": "Scale",
      "version": "v1",
      "group": "autoscaling",
    },
    "object": {
      "metadata": {
        "name": "nginx"
      },
      "spec": spec,
    }
  }
}

input_parameters_valid_range = {
    "ranges": [
    {
        "min_replicas": 5,
        "max_replicas": 35
    }]
}

input_parameters_zero_range = {
    "ranges": [
    {
        "min_replicas": 0,
        "max_replicas": 0
    }]
}

input_parameters_multi_range = {
    "ranges": [
    {
        "min_replicas": 0,
        "max_replicas": 0
    },
    {
        "min_replicas": 3,
        "max_replicas": 50
    }]
}

