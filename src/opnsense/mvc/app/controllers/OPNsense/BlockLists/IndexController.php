<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 */

namespace OPNsense\BlockLists;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->generalForm = $this->getForm('general');
        $this->view->categoriesForm = $this->getForm('categories');
        /* the web policies by user (2026-11-19): their switch, and the dialog of one policy */
        $this->view->policiesForm = $this->getForm('policies');
        $this->view->formDialogPolicy = $this->getForm('dialogPolicy');
        $this->view->pick('OPNsense/BlockLists/index');
    }
}
