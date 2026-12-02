package forge

import rego.v1

default allow := true

deny contains msg if {
    endswith(input.file, ".env")
    msg := "Cannot write to .env files"
}

deny contains msg if {
    contains(lower(input.command), "chmod 777")
    msg := "Overly permissive chmod 777 is forbidden"
}
