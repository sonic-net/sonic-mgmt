import pytest

from tests.common.helpers.assertions import pytest_assert


def describe_bad_api_result(res, err):
    """Explains why a platform API result could not be used, using the error reported by the server if any."""
    if res is None:
        if isinstance(err, dict) and err:
            msg = f": {err['msg']}" if err.get('msg') else ""
            if err.get('type') == 'NotImplementedError':
                return f"the API is not implemented on this platform{msg}"
            return f"the API raised on the DUT: {err.get('type') or 'an exception'}{msg}"
        return "the API returned None or raised on the DUT; check the DUT syslog for platform_api_server.py errors"
    if isinstance(res, dict) and '__class__' in res:
        name = f"{res['__module__']}.{res['__class__']}" if res.get('__module__') else res['__class__']
        return f"the API returned a non-serializable {name} object"
    if isinstance(res, str):
        return "the API returned a string, not a number"
    return f"the API returned a {type(res).__name__}"


class PlatformApiTestBase(object):
    """Platform API test base class"""

    failed_expectations = []

    def api_int_failure_message(self, res, api_name, conn):
        """
        Builds the failure message for a platform API result that is not an integer, including
        the error the platform API server reported for the last call on conn, if any.
        """
        err = getattr(conn, 'platform_api_last_error', None)
        return f"{api_name} returned {res!r}, expected an integer: {describe_bad_api_result(res, err)}"

    def get_api_int(self, api, conn, *args):
        """
        Calls the platform API helper api(conn, *args) and converts its result to int, or fails the test
        explaining what was returned and why.
        """
        res = api(conn, *args)
        try:
            return int(res)
        except (TypeError, ValueError):
            api_name = f"{api.__module__.rsplit('.', 1)[-1]}.{api.__name__}"
            if args:
                api_name += f"({', '.join(str(arg) for arg in args)})"
            pytest.fail(self.api_int_failure_message(res, api_name, conn))

    def expect(self, expr, err_msg):
        """
        A pytest method can call this method multiple times. It will accumulate
        error messages for each expression which would have failed an
        assertion in failed_expectations. When the test method is ready to
        check if any of the previous expressions passed to this function would
        have failed an assertion, it should call assert_expectations()
        """
        if not expr:
            self.failed_expectations.append(err_msg)
        return expr

    def assert_expectations(self):
        """
        Checks if there are any error messages waiting in failed_expectations.
        If so, it will fail an assert and pass a concatenation of all pending
        error messages. It will also clear failed_expectations to prepare it
        for the next use.
        """
        if len(self.failed_expectations) > 0:
            err_msg = ", ".join(self.failed_expectations)
            # TODO: When we move to Python 3.3+, we can use self.failed_expectations.clear() instead
            del self.failed_expectations[:]
            pytest_assert(False, err_msg)

    def get_len_failed_expectations(self):
        return len(self.failed_expectations)
