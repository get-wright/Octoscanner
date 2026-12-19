# Independently authored static-analysis input. Never execute this file.


def repeated(left, right):
    twin(left, left)  # match: repeated-argument
    twin(left, right)  # no match
    twin(left + right, left + right)  # match: repeated-argument


def sequences(first, second):
    launch(7, strict=True)  # match: zero-length argument ellipsis
    launch(7, first, second, strict=True)  # match: multi-argument ellipsis
    launch(8, first, strict=True)  # no match
    launch(7, first, strict=False)  # no match
    choose_alpha(first)  # match: alternative-calls
    choose_beta(first, second)  # match: alternative-calls
    choose_gamma(first)  # no match


def enclosure(item):
    inspect_value(item)  # match: inside-binding
    inspect_value(other)  # no match: enclosing parameter differs


inspect_value(outside)  # no match: not inside a function


def exclusions(payload):
    verify_value(payload)  # match: exclude-trusted
    verify_value(payload, trusted=False)  # match: exclude-trusted
    verify_value(payload, trusted=True)  # no match


def focus(primary, secondary):
    highlight(primary, secondary)  # match range: primary, not the call


def statement_sequence():
    data = seed_value()
    unrelated()
    consume_value(data)  # match: statement-gap starts at assignment


def wrong_sequence():
    value = seed_value()
    consume_value(different)  # no match: metavariable mismatch


def downward_sequence(flag):
    downward_data = seed_value()
    if flag:
        consume_value(downward_data)  # match: may enter a descendant block


def upward_sequence(flag):
    if flag:
        upward_data = seed_value()
    consume_value(upward_data)  # no match: ellipsis cannot escape its starting block


def negative_range(value):
    range_gate()
    range_sink(value)  # match: larger negative span does not remove this call


def nesting(first, second):
    nested_alpha(first)  # match
    nested_alpha(None)  # no match: negative branch
    nested_beta(second)  # match


nested_beta(outside)  # no match: missing containing function
