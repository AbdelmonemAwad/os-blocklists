<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 */

namespace OPNsense\BlockLists;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->generalForm = $this->getForm('general');
        $this->view->categoriesForm = $this->getForm('categories');
        /* the web policies by user (2026-11-20): their switch, and the dialog of one policy */
        $this->view->policiesForm = $this->getForm('policies');
        $this->view->formDialogPolicy = $this->getForm('dialogPolicy');
        $this->view->pick('OPNsense/BlockLists/index');
    }
}
