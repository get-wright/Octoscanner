# Independently authored STATIC ANALYSIS ONLY. Never import or execute.


def loop_carried(flag):
    first = 'safe'
    second = 'safe'
    while flag:
        second = first
        first = source()
    sink(second)  # requires a loop fixed point, not just one body pass


def for_loop(items):
    value = 'safe'
    for item in items:
        value = source()
    sink(value)


def loop_may_not_run(flag):
    value = source()
    while flag:
        value = 'safe'
    sink(value)  # zero iterations preserve entry taint


def killed_after_loop(flag):
    value = source()
    while flag:
        sink('safe')
    value = 'safe'
    sink(value)  # no finding


def returning_branch(flag):
    if flag:
        value = source()
        return
    else:
        value = 'safe'
    sink(value)  # no finding: tainted branch terminated


def unreachable_after_return():
    value = source()
    return
    sink(value)  # no finding: unreachable statement


def all_branches_kill(flag):
    value = source()
    if flag:
        value = 'safe'
    else:
        value = sanitize(value)
    sink(value)  # no finding


def exception_path():
    exception_data = source()
    try:
        opaque()
    except Exception:
        sink(exception_data)


def finally_after_return():
    finally_data = source()
    try:
        return
    finally:
        sink(finally_data)
    sink(finally_data)  # no finding: still unreachable after finally


def unknown_receiver():
    receiver = source()
    receiver_result = receiver.transform('safe')
    sink(receiver_result)


def mutation_alias():
    items = []
    alias = items
    items.append(source())
    sink(alias)  # finding retained, incomplete mutation model


def attribute_alias(holder):
    holder_alias = holder
    holder.field = source()
    sink(holder_alias.field)  # finding retained, incomplete alias model


def dynamic_execution():
    dynamic_result = eval(source())
    sink(dynamic_result)  # scan text only; eval is never called


def callable_receiver():
    callable_value = source()
    callable_result = callable_value()
    sink(callable_result)


def chained_assignment():
    chain_first = chain_copy = source()
    sink(chain_copy)


def assignment_expression():
    if (expression_data := source()):
        pass
    sink(expression_data)


def loop_break(flag):
    break_data = 'safe'
    while flag:
        break_data = source()
        break
    sink(break_data)


def loop_continue(flag):
    continue_data = 'safe'
    while flag:
        continue_data = source()
        continue
        continue_data = 'safe'  # unreachable
    sink(continue_data)


def loop_else_kill(flag):
    else_data = source()
    while flag:
        else_data = 'safe'
        break
    else:
        else_data = 'safe'
    sink(else_data)  # no finding: both termination paths kill taint


def tokens(actual):
    same(__SAST_SLOT_0, actual)  # literal marker name, not a wildcard
    same(not_marker, actual)  # no match
    inspect("é", actual)  # focused bytes must account for UTF-8
    literal("...")  # quoted ellipsis is literal
    literal("anything")  # no match
    literal(...)  # no match: ordinary source Ellipsis is not that string
    money("$")  # ordinary dollar string
    equivalent(
        actual + secondary,
        (actual +  # $NOT_A_PATTERN_TOKEN ...
         secondary),
    )
