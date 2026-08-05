package authz

# stage-4의 canViewDocument / canEditDocument와 동일한 규칙을
# Go 코드가 아니라 선언적 정책(Rego)으로 표현한 것입니다.
# 애플리케이션 코드는 "누가 어떤 속성을 가졌는지"만 input으로 넘기고,
# "허용할지 말지"는 이 파일이 결정합니다 — 정책과 코드의 분리.

default allow_view = false

# admin은 뭐든 열람 가능
allow_view {
	input.role == "admin"
}

# 본인 소유 문서는 열람 가능
allow_view {
	input.username == input.owner
}

# 같은 부서 문서는 열람 가능
allow_view {
	input.department == input.doc_department
}

default allow_edit = false

# 열람보다 엄격한 정책: admin이거나 본인 소유일 때만 수정 가능
# (같은 부서라고 수정까지 허용하지 않음)
allow_edit {
	input.role == "admin"
}

allow_edit {
	input.username == input.owner
}
