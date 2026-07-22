package authz

default allow_view = false

# admin은 뭐든 열람 가능
allow_view {
	input.role == "admin"
}

# 본인 소유 문서는 열람 가능
allow_view {
	input.username == input.owner
}

# TODO: 같은 부서(input.department == input.doc_department)면 열람을 허용하는
# 규칙을 여기에 추가하세요. 위의 규칙들과 같은 형태로 작성하면 됩니다.

default allow_edit = false

# 열람보다 엄격한 정책: admin이거나 본인 소유일 때만 수정 가능
allow_edit {
	input.role == "admin"
}

allow_edit {
	input.username == input.owner
}
