from collections import OrderedDict
from copy import deepcopy
from threading import Lock
from uuid import uuid4


# Temporary server-side assessment storage
_assessments = OrderedDict()
_lock = Lock()

MAX_ACTIVE_ASSESSMENTS = 20


def save_assessment(data, assessment_id=None):
    """Store the current validated assessment temporarily."""

    if not assessment_id:
        assessment_id = str(uuid4())

    with _lock:

        _assessments[assessment_id] = deepcopy(data)

        _assessments.move_to_end(assessment_id)

        # Limit temporary memory usage
        while len(_assessments) > MAX_ACTIVE_ASSESSMENTS:
            _assessments.popitem(last=False)

    return assessment_id


def get_assessment(assessment_id):
    """Retrieve the current assessment."""

    if not assessment_id:
        return None

    with _lock:

        data = _assessments.get(assessment_id)

        if data is None:
            return None

        _assessments.move_to_end(assessment_id)

        return deepcopy(data)