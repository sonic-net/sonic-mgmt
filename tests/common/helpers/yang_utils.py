import logging

from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)


def run_yang_validation(duthost, stage="validation"):
    """
    Run YANG validation on a single DUT by applying an empty patch.

    Args:
        duthost: DUT host object to run validation on
        stage: Label for logging (e.g., "pre-test", "post-test")

    Returns:
        dict: {'failed': bool, 'error': str (only if failed)}
    """
    logger.info(f"Running YANG validation on {duthost.hostname} ({stage})")
    try:
        command = 'echo "[]" | sudo config apply-patch /dev/stdin'
        mismatch = "after applying patch to config, there are still some parts not updated"
        result = None

        def apply_patch_until_no_mismatch():
            nonlocal result
            result = None  # Do not reuse the previous result if this attempt raises.
            result = duthost.shell(command, module_ignore_errors=True)

            if result['rc'] != 0 and any(
                mismatch in " ".join((result.get(stream) or "").lower().split()) for stream in ("stderr", "stdout")
            ):
                logger.warning(f"CONFIG_DB changed during YANG validation on {duthost.hostname}")
                return False
            return True

        wait_until(30, 5, 0, apply_patch_until_no_mismatch)

        if result['rc'] != 0:
            error = result.get('stderr') or result.get('stdout') or 'Unknown error'
            logger.error(f"YANG validation failed on {duthost.hostname} ({stage}): {error}")
            return {'failed': True, 'error': error}
        else:
            logger.info(f"YANG validation passed on {duthost.hostname} ({stage})")
            return {'failed': False, 'error': ''}

    except Exception as e:
        logger.error(f"Exception during YANG validation on {duthost.hostname} ({stage}): {str(e)}")
        return {'failed': True, 'error': str(e)}
