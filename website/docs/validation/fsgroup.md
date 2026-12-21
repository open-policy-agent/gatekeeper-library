---
id: fsgroup
title: FS Group
---

# FS Group

## Description
Controls allocating an FSGroup that owns the Pod's volumes. Corresponds to the `fsGroup` field in a PodSecurityPolicy. For more information, see https://kubernetes.io/docs/concepts/policy/pod-security-policy/#volumes-and-file-systems

## Template
```yaml
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8spspfsgroup
  annotations:
    metadata.gatekeeper.sh/title: "FS Group"
    metadata.gatekeeper.sh/version: 1.1.1
    description: >-
      Controls allocating an FSGroup that owns the Pod's volumes. Corresponds
      to the `fsGroup` field in a PodSecurityPolicy. For more information, see
      https://kubernetes.io/docs/concepts/policy/pod-security-policy/#volumes-and-file-systems
spec:
  crd:
    spec:
      names:
        kind: K8sPSPFSGroup
      validation:
        # Schema for the `parameters` field
        openAPIV3Schema:
          type: object
          description: >-
            Controls allocating an FSGroup that owns the Pod's volumes. Corresponds
            to the `fsGroup` field in a PodSecurityPolicy. For more information, see
            https://kubernetes.io/docs/concepts/policy/pod-security-policy/#volumes-and-file-systems
          properties:
            rule:
              description: "An FSGroup rule name."
              enum:
                - MayRunAs
                - MustRunAs
                - RunAsAny
              type: string
            ranges:
              type: array
              description: "GID ranges affected by the rule."
              items:
                type: object
                properties:
                  min:
                    description: "The minimum GID in the range, inclusive."
                    type: integer
                  max:
                    description: "The maximum GID in the range, inclusive."
                    type: integer
  targets:
    - target: admission.k8s.gatekeeper.sh
      code:
      - engine: K8sNativeValidation
        source:
          variables:
          - name: isUpdate
            expression: has(request.operation) && request.operation == "UPDATE"
          - name: hasFsGroup
            expression: has(variables.anyObject.spec.securityContext) && has(variables.anyObject.spec.securityContext.fsGroup)
          - name: podName
            expression: |
              has(variables.anyObject.metadata) && has(variables.anyObject.metadata.name) ? string(variables.anyObject.metadata.name) : "unspecified"
          - name: ruleString
            expression: |
              !has(variables.params.rule) ? "unspecified" : string(variables.params.rule)
          - name: rangesString
            expression: |
              !has(variables.params.ranges) ? "unspecified" : size(variables.params.ranges) == 0 ? "empty" : variables.params.ranges.map(r, "{min: " + (has(r.min) ? string(r.min) : "unspecified") + ", max: " + (has(r.max) ? string(r.max) : "unspecified") + "}").join(", ")
          - name: input_fsGroup_allowed
            expression: |
              !has(variables.params.rule) ? true : variables.params.rule == "RunAsAny" ? true : variables.params.rule == "MayRunAs" && !variables.hasFsGroup ? true : (variables.params.rule == "MayRunAs" || variables.params.rule == "MustRunAs") && variables.hasFsGroup && has(variables.params.ranges) ? variables.params.ranges.exists(range, has(range.min) && has(range.max) && range.min <= variables.anyObject.spec.securityContext.fsGroup && range.max >= variables.anyObject.spec.securityContext.fsGroup) : false
          validations:
          - expression: 'variables.isUpdate || variables.input_fsGroup_allowed'
            messageExpression: '"The provided pod spec fsGroup is not allowed, pod: " + variables.podName + ". Allowed fsGroup rule: " + variables.ruleString + ", allowed fsGroup ranges: " + variables.rangesString'
      - engine: Rego
        source:
          rego: |
            package k8spspfsgroup

            import data.lib.exclude_update.is_update

            violation[{"msg": msg, "details": {}}] {
                # spec.securityContext.fsGroup field is immutable.
                not is_update(input.review)
                has_field(input.parameters, "rule")
                spec := input.review.object.spec
                not input_fsGroup_allowed(spec)
                msg := sprintf("The provided pod spec fsGroup is not allowed, pod: %v. Allowed fsGroup: %v", [pod_name, input.parameters])
            }

            # A Pod created with generateName may have no name yet. An undefined name must not suppress the violation.
            pod_name = name {
                metadata := object.get(input.review.object, "metadata", {})
                name := object.get(metadata, "name", "unspecified")
            }

            input_fsGroup_allowed(_) {
                # RunAsAny - No range is required. Allows any fsGroup ID to be specified.
                input.parameters.rule == "RunAsAny"
            }
            input_fsGroup_allowed(spec) {
                # MustRunAs - Validates pod spec fsgroup against all ranges
                input.parameters.rule == "MustRunAs"
                fg := spec.securityContext.fsGroup
                count(input.parameters.ranges) > 0
                range := input.parameters.ranges[_]
                value_within_range(range, fg)
            }
            input_fsGroup_allowed(spec) {
                # MayRunAs - Validates pod spec fsgroup against all ranges or allow pod spec fsgroup to be left unset
                input.parameters.rule == "MayRunAs"
                not has_field(spec, "securityContext")
            }
            input_fsGroup_allowed(spec) {
                # MayRunAs - Validates pod spec fsgroup against all ranges or allow pod spec fsgroup to be left unset
                input.parameters.rule == "MayRunAs"
                not spec.securityContext.fsGroup
            }
            input_fsGroup_allowed(spec) {
                # MayRunAs - Validates pod spec fsgroup against all ranges or allow pod spec fsgroup to be left unset
                input.parameters.rule == "MayRunAs"
                fg := spec.securityContext.fsGroup
                count(input.parameters.ranges) > 0
                range := input.parameters.ranges[_]
                value_within_range(range, fg)
            }
            value_within_range(range, value) {
                range.min <= value
                range.max >= value
            }
            # has_field returns whether an object has a field
            has_field(object, field) = true {
                object[field]
            }
          libs:
            - |
              package lib.exclude_update

              is_update(review) {
                  review.operation == "UPDATE"
              }

```

### Usage
```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/template.yaml
```
## Examples
<details>
<summary>fsgroup</summary>

<details>
<summary>constraint</summary>

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPFSGroup
metadata:
  name: psp-fsgroup
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    rule: "MayRunAs" #"MustRunAs" #"MayRunAs", "RunAsAny"
    ranges:
    - min: 1
      max: 1000

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/constraint.yaml
```

</details>

<details>
<summary>example-disallowed</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-disallowed
spec:
  securityContext:
    fsGroup: 2000                           # directory will have group ID 2000
  volumes:
  - name: fsgroup-demo-vol
    emptyDir: {}
  containers:
  - name: fsgroup-demo
    image: busybox
    command: [ "sh", "-c", "sleep 1h" ]
    volumeMounts:
    - name: fsgroup-demo-vol
      mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_disallowed.yaml
```

</details>
<details>
<summary>example-disallowed-negative</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-negative
spec:
  securityContext:
    fsGroup: -1 # an explicit value is not the same as an omitted fsGroup
  containers:
    - name: nginx
      image: nginx

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_disallowed_negative.yaml
```

</details>
<details>
<summary>example-allowed</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-allowed
spec:
  securityContext:
    fsGroup: 500 # directory will have group ID 500
  volumes:
    - name: fsgroup-demo-vol
      emptyDir: {}
  containers:
    - name: fsgroup-demo
      image: busybox
      command: ["sh", "-c", "sleep 1h"]
      volumeMounts:
        - name: fsgroup-demo-vol
          mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_allowed.yaml
```

</details>
<details>
<summary>example-allowed-omitted-fsgroup</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: nginx-fsgroup-omitted
spec:
  containers:
    - name: nginx
      image: nginx

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-mustrunas/example_disallowed_omitted.yaml
```

</details>


</details><details>
<summary>fsgroup-no-rules</summary>

<details>
<summary>constraint</summary>

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPFSGroup
metadata:
  name: psp-fsgroup
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    ranges:
    - min: 1
      max: 1000

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/constraint2.yaml
```

</details>

<details>
<summary>example-allowed</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-disallowed
spec:
  securityContext:
    fsGroup: 2000                           # directory will have group ID 2000
  volumes:
  - name: fsgroup-demo-vol
    emptyDir: {}
  containers:
  - name: fsgroup-demo
    image: busybox
    command: [ "sh", "-c", "sleep 1h" ]
    volumeMounts:
    - name: fsgroup-demo-vol
      mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_disallowed.yaml
```

</details>
<details>
<summary>example-allowed</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-allowed
spec:
  securityContext:
    fsGroup: 500 # directory will have group ID 500
  volumes:
    - name: fsgroup-demo-vol
      emptyDir: {}
  containers:
    - name: fsgroup-demo
      image: busybox
      command: ["sh", "-c", "sleep 1h"]
      volumeMounts:
        - name: fsgroup-demo-vol
          mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_allowed.yaml
```

</details>


</details><details>
<summary>fsgroup-empty-ranges</summary>

<details>
<summary>constraint</summary>

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPFSGroup
metadata:
  name: psp-fsgroup
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    rule: "MustRunAs" #"MayRunAs", "RunAsAny"
    ranges: [] # empty ranges should result in violation

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/constraint3.yaml
```

</details>

<details>
<summary>example-disallowed-2000</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-disallowed
spec:
  securityContext:
    fsGroup: 2000                           # directory will have group ID 2000
  volumes:
  - name: fsgroup-demo-vol
    emptyDir: {}
  containers:
  - name: fsgroup-demo
    image: busybox
    command: [ "sh", "-c", "sleep 1h" ]
    volumeMounts:
    - name: fsgroup-demo-vol
      mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_disallowed.yaml
```

</details>
<details>
<summary>example-disallowed-500</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-allowed
spec:
  securityContext:
    fsGroup: 500 # directory will have group ID 500
  volumes:
    - name: fsgroup-demo-vol
      emptyDir: {}
  containers:
    - name: fsgroup-demo
      image: busybox
      command: ["sh", "-c", "sleep 1h"]
      volumeMounts:
        - name: fsgroup-demo-vol
          mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_allowed.yaml
```

</details>


</details><details>
<summary>fsgroup-mustrunas</summary>

<details>
<summary>constraint</summary>

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPFSGroup
metadata:
  name: psp-fsgroup-mustrunas
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    rule: "MustRunAs"
    ranges:
    - min: 1
      max: 1000

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-mustrunas/constraint.yaml
```

</details>

<details>
<summary>example-disallowed-omitted-fsgroup</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: nginx-fsgroup-omitted
spec:
  containers:
    - name: nginx
      image: nginx

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-mustrunas/example_disallowed_omitted.yaml
```

</details>
<details>
<summary>example-disallowed-omitted-fsgroup-generate-name</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  generateName: nginx-fsgroup-omitted-
spec:
  containers:
    - name: nginx
      image: nginx

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-mustrunas/example_disallowed_generate_name.yaml
```

</details>
<details>
<summary>example-disallowed-negative</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-negative
spec:
  securityContext:
    fsGroup: -1 # an explicit value is not the same as an omitted fsGroup
  containers:
    - name: nginx
      image: nginx

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_disallowed_negative.yaml
```

</details>
<details>
<summary>example-allowed-in-range</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: nginx-fsgroup-mustrunas-allowed
spec:
  securityContext:
    fsGroup: 500
  containers:
    - name: nginx
      image: nginx

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-mustrunas/example_allowed.yaml
```

</details>


</details><details>
<summary>fsgroup-range-without-min</summary>

<details>
<summary>constraint</summary>

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPFSGroup
metadata:
  name: psp-fsgroup-no-min
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    rule: "MustRunAs"
    ranges:
    - max: 1000 # min is missing, so this range matches nothing

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-no-min/constraint.yaml
```

</details>

<details>
<summary>example-disallowed-500</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-allowed
spec:
  securityContext:
    fsGroup: 500 # directory will have group ID 500
  volumes:
    - name: fsgroup-demo-vol
      emptyDir: {}
  containers:
    - name: fsgroup-demo
      image: busybox
      command: ["sh", "-c", "sleep 1h"]
      volumeMounts:
        - name: fsgroup-demo-vol
          mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_allowed.yaml
```

</details>


</details><details>
<summary>fsgroup-range-without-max</summary>

<details>
<summary>constraint</summary>

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPFSGroup
metadata:
  name: psp-fsgroup-no-max
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    rule: "MustRunAs"
    ranges:
    - min: 1 # max is missing, so this range matches nothing

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup-no-max/constraint.yaml
```

</details>

<details>
<summary>example-disallowed-500</summary>

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fsgroup-allowed
spec:
  securityContext:
    fsGroup: 500 # directory will have group ID 500
  volumes:
    - name: fsgroup-demo-vol
      emptyDir: {}
  containers:
    - name: fsgroup-demo
      image: busybox
      command: ["sh", "-c", "sleep 1h"]
      volumeMounts:
        - name: fsgroup-demo-vol
          mountPath: /data/demo

```

Usage

```shell
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper-library/master/library/pod-security-policy/fsgroup/samples/psp-fsgroup/example_allowed.yaml
```

</details>


</details>