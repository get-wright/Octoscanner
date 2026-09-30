# Independently authored static-analysis input. Never execute this file.


def direct():
    direct_data = external_value()
    direct_copy = direct_data
    emit_value(direct_copy)  # match: local-flow


def branch(flag):
    if flag:
        branch_data = external_value()
    else:
        branch_data = "constant"
    emit_value(branch_data)  # match: local-flow


def killed():
    overwritten = external_value()
    overwritten = "constant"
    emit_value(overwritten)  # no match: reassignment kills taint


def sanitized():
    unsafe_value = external_value()
    safe_value = clean_value(unsafe_value)
    emit_value(safe_value)  # no match: sanitizer result


def discarded_sanitizer():
    original = external_value()
    clean_value(original)
    emit_value(original)  # match: sanitizer has no persistent side effect


def unknown_result():
    opaque = unknown_transform(external_value())
    emit_value(opaque)  # match: default argument-to-result propagation


def irrelevant_argument():
    unrelated_data = external_value()
    emit_value("constant", unrelated_data)  # no match: focused first argument


def unsafe_query(request):
    user_name = request.POST.get("name")
    injected_sql = "SELECT * FROM users WHERE name='" + user_name + "'"
    Account.objects.raw(injected_sql)  # match: focused-sql


def bound_parameter(request):
    parameter = request.POST.get("name")
    Account.objects.raw("SELECT * FROM users WHERE name=%s", [parameter])
    # no match: parameter is tainted but the query template is not


def independent_names(source_name, sink_name):
    named_data = named_input(source_name)
    named_output(sink_name, named_data)  # match: names need not unify


def source_default(plain):
    source_wrapper(inner_source_sink(plain))  # match: nonexact-source-default


def source_exact(plain):
    exact_source_wrapper(exact_source_sink(plain))  # no match


def source_exact_result():
    exact_result = exact_source_wrapper("constant")
    exact_source_sink(exact_result)  # match: exact-source


def sanitizer_default():
    sanitizer_wrapper(inner_sanitizer_sink(raw_value()))  # no match


def sanitizer_exact():
    exact_sanitizer_wrapper(exact_sanitizer_sink(raw_value()))  # match


def sanitizer_exact_result():
    exact_safe = exact_sanitizer_wrapper(raw_value())
    exact_sanitizer_sink(exact_safe)  # no match: sanitized result
